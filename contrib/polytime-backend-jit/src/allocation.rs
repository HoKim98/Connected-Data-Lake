//! Places virtual integer values before a native emitter sees a record.
//!
//! Register pressure is measured over the control-flow graph. Whole values
//! leave registers only through the two invocation-private storage opcodes.

use ::polyasm_format::{
    bank::{Bank, SCHEMA_SLOTS},
    executable::{Opcode, STACK_POINTER},
    ir::Program,
    register::{Register, RegisterSet},
    spill::Slot,
    written::{Field, Written, written},
};
use ::polytime_core::Result;
use ::wasm_direct_core::{
    error::{bail, error},
    primitive::ShortPrimitive,
};
use alloc::{collections::BTreeSet, vec, vec::Vec};

use crate::analysis::steps::{Bodies, Body, Masking, Opening, Step};

mod inlining;

/// The integer file and entry convention of the selected native machine.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// X0..X8 occupy native R1..R9; native R0 is scratch and return transport.
    LinuxEbpf,
    /// X0..X9 occupy native R0..R9; R10 remains the native frame pointer.
    IndependentBpf,
    /// X0..X18 occupy native x0..x18; x19 holds the window base, x20 and x21
    /// are the directive scratch pair and x29 is the native frame pointer.
    Dpu,
}

impl Target {
    #[inline]
    const fn registers(self) -> &'static [Register] {
        match self {
            Self::LinuxEbpf => &[
                Register::R0,
                Register::R1,
                Register::R2,
                Register::R3,
                Register::R4,
                Register::R5,
                Register::R6,
                Register::R7,
                Register::R8,
            ],
            Self::IndependentBpf => &[
                Register::R0,
                Register::R1,
                Register::R2,
                Register::R3,
                Register::R4,
                Register::R5,
                Register::R6,
                Register::R7,
                Register::R8,
                Register::R9,
            ],
            Self::Dpu => &[
                Register::R0,
                Register::R1,
                Register::R2,
                Register::R3,
                Register::R4,
                Register::R5,
                Register::R6,
                Register::R7,
                Register::R8,
                Register::R9,
                Register::R10,
                Register::R11,
                Register::R12,
                Register::R13,
                Register::R14,
                Register::R15,
                Register::R16,
                Register::R17,
                Register::R18,
            ],
        }
    }
}

/// One complete program and the machine that will receive its registers.
pub struct Allocating<'a, P: Program + ?Sized> {
    pub program: &'a P,
    pub target: Target,
    /// The root of the call graph being lowered. Other records retain their
    /// IR.
    pub entry: u32,
}

/// A record's externally supplied value and its entry register after placement.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Input {
    pub value: Register,
    pub register: Register,
}

/// Placement evidence for one record, including the entry binding contract.
#[derive(Clone, Debug)]
pub struct Record {
    pub record: u32,
    pub inputs: Vec<Input>,
    pub peak_live_values: u32,
    pub renamed_values: u32,
    pub spilled_values: u32,
    pub private_slots: u32,
    pub spills: u32,
    pub restores: u32,
}

/// The ordinary PolyASM program to emit, with its allocation evidence.
#[derive(Clone, Debug)]
pub struct Allocated {
    pub program: Bodies,
    pub records: Vec<Record>,
}

#[derive(Copy, Clone, Debug)]
struct Traffic {
    reads: RegisterSet,
    writes: RegisterSet,
}

#[derive(Clone, Debug)]
struct Flow {
    traffic: Vec<Traffic>,
    successors: Vec<Vec<usize>>,
    arriving: Vec<RegisterSet>,
    leaving: Vec<RegisterSet>,
    reachable: Vec<bool>,
    frame_origins: Vec<Option<usize>>,
    frame_restores: Vec<RegisterSet>,
}

#[derive(Clone, Debug)]
struct Placement {
    colors: [Option<Register>; Register::WIDTH],
    slots: [Option<Slot>; Register::WIDTH],
    scratch: Vec<Register>,
    inputs: Vec<Input>,
    occupied_slots: BTreeSet<u16>,
    call_slots: [Option<Slot>; Register::WIDTH],
    argument_slots: [Option<Slot>; Register::WIDTH],
}

/// Allocates a complete call graph. Callers preserve their live values before
/// transferring to another record's independently placed entry convention.
pub fn allocate<P: Program + ?Sized>(
    named: Allocating<'_, P>,
) -> Result<Allocated> {
    let Allocating {
        program,
        target,
        entry,
    } = named;
    let source = Bodies::from_ir(program)?;
    let mut selected = vec![false; source.bodies().len()];
    let mut pending = vec![entry];
    while let Some(record) = pending.pop() {
        let ordinal = source
            .bodies()
            .iter()
            .position(|body| body.record == record)
            .ok_or_else(|| {
                error!(InvalidData, "native entry names no record")
            })?;
        if selected[ordinal] {
            continue;
        }
        selected[ordinal] = true;
        for step in source.window(&source.bodies()[ordinal]) {
            if crate::schema::schema(step.opcode).enters_a_record {
                pending.push(source.entered(step)?);
            }
        }
    }
    let mut flows = Vec::new();
    for (ordinal, body) in source.bodies().iter().enumerate() {
        if selected[ordinal] {
            flows.push(flow(Flowing {
                source: &source,
                body,
                entries: &[],
            })?);
        } else {
            flows.push(Flow {
                traffic: Vec::new(),
                successors: Vec::new(),
                arriving: vec![RegisterSet::EMPTY],
                leaving: Vec::new(),
                reachable: vec![false; body.count.to_usize()],
                frame_origins: vec![None; body.count.to_usize()],
                frame_restores: vec![RegisterSet::EMPTY; body.count.to_usize()],
            });
        }
    }
    loop {
        let entries: Vec<_> =
            flows.iter().map(|flow| flow.arriving[0]).collect();
        let mut changed = false;
        for (ordinal, body) in source.bodies().iter().enumerate() {
            if !selected[ordinal] {
                continue;
            }
            let next = flow(Flowing {
                source: &source,
                body,
                entries: &entries,
            })?;
            changed |= next.arriving[0] != entries[ordinal];
            flows[ordinal] = next;
        }
        if !changed {
            break;
        }
    }
    let mut placements = Vec::new();
    for (ordinal, (body, flow)) in
        source.bodies().iter().zip(&flows).enumerate()
    {
        if !selected[ordinal] {
            placements.push(Placement {
                colors: [None; Register::WIDTH],
                slots: [None; Register::WIDTH],
                scratch: Vec::new(),
                inputs: Vec::new(),
                occupied_slots: BTreeSet::new(),
                call_slots: [None; Register::WIDTH],
                argument_slots: [None; Register::WIDTH],
            });
            continue;
        }
        initialized(Initializing {
            source: &source,
            body,
            flow,
        })?;
        placements.push(place(Placing {
            source: &source,
            body,
            flow,
            target,
        })?);
    }
    let mut output = Bodies::empty(Opening {
        entry: Some(entry),
        data: source.data(),
    });
    let mut records = Vec::new();
    let mut relocated_calls = Vec::new();
    for (ordinal, body) in source.bodies().iter().enumerate() {
        let plan = placements[ordinal].clone();
        let rewritten = if selected[ordinal] {
            rewrite(Rewriting {
                source: &source,
                body,
                flow: &flows[ordinal],
                placement: plan,
                callees: &placements,
                target,
                inline_depth: 0,
            })?
        } else {
            let mut calls = Vec::new();
            let mut steps = source.window(body).to_vec();
            for (position, step) in steps.iter_mut().enumerate() {
                if crate::schema::schema(step.opcode).enters_a_record {
                    calls.push(LocalCall {
                        position,
                        record: source.entered(step)?,
                    });
                } else if let Some(target) = step.target {
                    step.target = Some(
                        target.checked_sub(body.first).ok_or_else(|| {
                            error!(
                                InvalidData,
                                "unallocated branch precedes its record"
                            )
                        })?,
                    );
                }
            }
            Rewritten {
                tables: source
                    .window(body)
                    .iter()
                    .map(|step| source.table(step).to_vec())
                    .collect(),
                masks: source
                    .window(body)
                    .iter()
                    .map(|step| source.mask_of(step).unwrap_or(0))
                    .collect(),
                steps,
                calls,
                record: Record {
                    record: body.record,
                    inputs: Vec::new(),
                    peak_live_values: 0,
                    renamed_values: 0,
                    spilled_values: 0,
                    private_slots: 0,
                    spills: 0,
                    restores: 0,
                },
            }
        };
        let first = output.step_count()?;
        let name = output.push_name(
            core::str::from_utf8(source.name(body)).map_err(|_| {
                error!(InvalidData, "a record name is not UTF-8")
            })?,
        )?;
        for (local, mut step) in rewritten.steps.into_iter().enumerate() {
            let original_call =
                rewritten.calls.iter().find(|call| call.position == local);
            if let Some(call) = original_call {
                relocated_calls.push(CallTarget {
                    position: output.step_count()?,
                    record: call.record,
                });
            } else if let Some(landing) = step.target {
                step.target =
                    Some(first.checked_add(landing).ok_or_else(|| {
                        error!(OutOfMemory, "allocated branch overflow")
                    })?);
            }
            let arms = rewritten
                .tables
                .get(local)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            step.table = output.push_table(arms)?;
            step.table_len = u32::try_from(arms.len())
                .map_err(|_| error!(OutOfMemory, "allocated table overflow"))?;
            let mask = rewritten.masks.get(local).copied().unwrap_or(0);
            step.mask = output.push_mask(&Masking {
                opcode: step.opcode,
                value: mask,
            })?;
            output.push_step(step)?;
        }
        output.push_body(Body {
            first,
            count: output.step_count()? - first,
            name,
            ..body.clone()
        })?;
        if selected[ordinal] {
            records.push(rewritten.record);
        }
    }
    for called in relocated_calls {
        let target = output
            .bodies()
            .iter()
            .find(|body| body.record == called.record)
            .ok_or_else(|| error!(InvalidData, "allocated call has no callee"))?
            .first;
        output.steps_mut()[called.position.to_usize()].target = Some(target);
    }
    output.mark_landings();
    Ok(Allocated {
        program: output,
        records,
    })
}

struct CallTarget {
    position: u32,
    record: u32,
}
struct LocalCall {
    position: usize,
    record: u32,
}

struct Flowing<'a> {
    source: &'a Bodies,
    body: &'a Body,
    entries: &'a [RegisterSet],
}

fn flow(named: Flowing<'_>) -> Result<Flow> {
    let Flowing {
        source,
        body,
        entries,
    } = named;
    let steps = source.window(body);
    if steps.is_empty() {
        bail!(InvalidData, "native allocation needs a nonempty record");
    }
    let mut traffic = Vec::new();
    let mut successors = Vec::new();
    for (position, step) in steps.iter().enumerate() {
        let mut moved = operands(step)?;
        if step.opcode == Opcode::Ret {
            moved.reads = return_values(body)?;
        }
        if step.opcode == Opcode::PopFrameRestore {
            moved.writes =
                polyasm_format::saved::banked(step.aux).ok_or_else(|| {
                    error!(InvalidData, "invalid frame restore mask")
                })?;
        }
        if crate::schema::schema(step.opcode).enters_a_record {
            let callee = source.entered(step)?;
            let ordinal = source
                .bodies()
                .iter()
                .position(|body| body.record == callee)
                .ok_or_else(|| {
                    error!(InvalidData, "allocation cannot find a callee")
                })?;
            moved.writes = return_values(&source.bodies()[ordinal])?;
            let entered =
                entries.get(ordinal).copied().unwrap_or(RegisterSet::EMPTY);
            for register in entered.iter() {
                let argument = usize::from(register.number());
                if argument < step.call_arguments() {
                    moved.reads = moved.reads.with(
                        step.regs[argument].ok_or_else(|| {
                            error!(
                                InvalidData,
                                "a call argument has no register"
                            )
                        })?,
                    );
                } else {
                    moved.reads = moved.reads.with(register);
                }
            }
        } else if polyasm_format::transfer::calls(step.opcode) {
            bail!(
                Unsupported,
                "native register placement requires the indirect or host call's explicit integer ABI"
            );
        }
        let mut next = Vec::new();
        let relative = |target: u32| -> Result<usize> {
            let local = target
                .checked_sub(body.first)
                .ok_or_else(|| {
                    error!(InvalidData, "branch precedes its record")
                })?
                .to_usize();
            if local >= steps.len() {
                bail!(InvalidData, "branch leaves its record");
            }
            Ok(local)
        };
        if step.opcode == Opcode::BrTable32 {
            for arm in source.table(step) {
                let arm = arm
                    .ok_or_else(|| {
                        error!(
                            InvalidData,
                            "a jump-table arm has no destination"
                        )
                    })?
                    .to_usize();
                if arm >= steps.len() {
                    bail!(InvalidData, "jump-table arm leaves its record");
                }
                if !next.contains(&arm) {
                    next.push(arm);
                }
            }
        } else if step.opcode == Opcode::Jump {
            next.push(relative(step.target.ok_or_else(|| {
                error!(InvalidData, "jump has no destination")
            })?)?);
        } else if !matches!(step.opcode, Opcode::Ret | Opcode::Trap) {
            if position + 1 < steps.len() {
                next.push(position + 1);
            }
            if polyasm_format::transfer::branches(step.opcode)
                || step.opcode.operand_layout()
                    == polyasm_format::executable::OperandLayout::SteppedTarget
            {
                next.push(relative(step.target.ok_or_else(|| {
                    error!(InvalidData, "branch has no destination")
                })?)?);
            }
        }
        traffic.push(moved);
        successors.push(next);
    }
    let mut reachable = vec![false; steps.len()];
    let mut pending = vec![0];
    while let Some(position) = pending.pop() {
        if reachable[position] {
            continue;
        }
        reachable[position] = true;
        pending.extend(successors[position].iter().copied());
    }
    let frame_origins = saved_frames(SavingFrames {
        steps,
        successors: &successors,
    })?;
    let mut frame_restores = vec![RegisterSet::EMPTY; steps.len()];
    let mut arriving = vec![RegisterSet::EMPTY; steps.len()];
    let mut leaving = arriving.clone();
    loop {
        let mut changed = false;
        for position in (0..steps.len()).rev() {
            if !reachable[position] {
                continue;
            }
            let mut out = RegisterSet::EMPTY;
            for successor in &successors[position] {
                out = out.union(arriving[*successor]);
            }
            let into = traffic[position].reads.union(RegisterSet::from_word(
                out.word() & !traffic[position].writes.word(),
            ));
            changed |= arriving[position] != into || leaving[position] != out;
            arriving[position] = into;
            leaving[position] = out;
        }
        for (position, origin) in frame_origins.iter().enumerate() {
            let Some(origin) = *origin else {
                continue;
            };
            let restored =
                leaving[position].intersection(traffic[position].writes);
            let read = traffic[origin].reads.union(restored);
            changed |= traffic[origin].reads != read;
            traffic[origin].reads = read;
            frame_restores[position] = restored;
        }
        if !changed {
            break;
        }
    }
    for (position, origin) in frame_origins.iter().enumerate() {
        if origin.is_some() {
            traffic[position].writes = frame_restores[position];
        }
    }
    Ok(Flow {
        traffic,
        successors,
        arriving,
        leaving,
        reachable,
        frame_origins,
        frame_restores,
    })
}

struct SavingFrames<'a> {
    steps: &'a [Step],
    successors: &'a [Vec<usize>],
}

/// A saved frame at a merge must have the same origin on every incoming path.
fn saved_frames(named: SavingFrames<'_>) -> Result<Vec<Option<usize>>> {
    let SavingFrames { steps, successors } = named;
    let mut states: Vec<Option<Vec<usize>>> = vec![None; steps.len()];
    states[0] = Some(Vec::new());
    let mut pending = vec![0];
    let mut origins = vec![None; steps.len()];
    while let Some(position) = pending.pop() {
        let mut state = states[position].clone().ok_or_else(|| {
            error!(InvalidData, "saved frame lost its incoming state")
        })?;
        let step = &steps[position];
        if step.opcode == Opcode::PushFrameSave && step.aux != 0 {
            state.push(position);
        }
        if step.opcode == Opcode::PopFrameRestore && step.aux != 0 {
            let origin = state.pop().ok_or_else(|| {
                error!(InvalidData, "restored bank has no saved frame")
            })?;
            if steps[origin].aux != step.aux {
                bail!(InvalidData, "a frame restores a different saved bank");
            }
            origins[position] = Some(origin);
        }
        for successor in &successors[position] {
            match &states[*successor] {
                Some(held) if *held != state => bail!(
                    InvalidData,
                    "control-flow join carries different saved frame invocations"
                ),
                Some(_) => {}
                None => {
                    states[*successor] = Some(state.clone());
                    pending.push(*successor);
                }
            }
        }
    }
    Ok(origins)
}

fn return_values(body: &Body) -> Result<RegisterSet> {
    let count = body.answers.ok_or_else(|| {
        error!(
            Unsupported,
            "native allocation requires a declared return register count"
        )
    })?;
    if count.to_usize() > Register::WIDTH {
        bail!(InvalidData, "return exceeds the integer register bank");
    }
    Ok(Register::EVERY[..count.to_usize()]
        .iter()
        .fold(RegisterSet::EMPTY, |set, register| set.with(*register)))
}

/// Read/write directions come from the registry; in-place destinations retain
/// their read. Frame masks are discharged at complete-program call boundaries.
fn operands(step: &Step) -> Result<Traffic> {
    let mut reads = RegisterSet::EMPTY;
    let mut writes = RegisterSet::EMPTY;
    let mut destinations = [false; SCHEMA_SLOTS];
    match written(step.opcode) {
        Written::One(field) => {
            destinations[0] = true;
            if matches!(field, Field::Lhs) {
                destinations[0] = false;
            }
            if step.opcode.banks().slots()[0] == Some(Bank::Integer) {
                writes = writes.with(step.regs[0].ok_or_else(|| {
                    error!(InvalidData, "a destination has no register")
                })?);
            }
        }
        Written::Halves { .. } => {
            destinations[0] = true;
            destinations[1] = true;
            for register in &step.regs[..2] {
                writes = writes.with(register.ok_or_else(|| {
                    error!(InvalidData, "a wide destination has no register")
                })?);
            }
        }
        Written::Nothing
        | Written::Memory
        | Written::Spill
        | Written::Unnamed
        | Written::Called => {}
    }
    for (slot, bank) in step.opcode.banks().slots().iter().enumerate() {
        if *bank == Some(Bank::Integer) && !destinations[slot] {
            reads = reads.with(step.regs[slot].ok_or_else(|| {
                error!(InvalidData, "an integer operand has no register")
            })?);
        }
    }
    if writes.contains(STACK_POINTER) {
        bail!(
            Unsupported,
            "a direct stack-pointer assignment requires a native frame operation"
        );
    }
    Ok(Traffic {
        reads: reads.without(STACK_POINTER),
        writes,
    })
}

struct Initializing<'a> {
    source: &'a Bodies,
    body: &'a Body,
    flow: &'a Flow,
}

/// Definite private-slot initialization is intersected at every CFG join.
fn initialized(named: Initializing<'_>) -> Result<()> {
    let Initializing { source, body, flow } = named;
    let steps = source.window(body);
    let slots: BTreeSet<_> = steps
        .iter()
        .filter(|step| polyasm_format::spill::effect(step.opcode).is_some())
        .map(|step| step.aux)
        .collect();
    if slots.is_empty() {
        return Ok(());
    }
    let mut before = vec![slots.clone(); steps.len()];
    let mut after = before.clone();
    let mut predecessors = vec![Vec::new(); steps.len()];
    for (position, successors) in flow.successors.iter().enumerate() {
        if flow.reachable[position] {
            for successor in successors {
                predecessors[*successor].push(position);
            }
        }
    }
    loop {
        let mut changed = false;
        for (position, step) in steps.iter().enumerate() {
            if !flow.reachable[position] {
                continue;
            }
            let mut incoming = if position == 0 {
                BTreeSet::new()
            } else {
                slots.clone()
            };
            for previous in &predecessors[position] {
                incoming =
                    incoming.intersection(&after[*previous]).copied().collect();
            }
            let mut outgoing = incoming.clone();
            if step.opcode == Opcode::XSpill64 {
                outgoing.insert(step.aux);
            }
            changed |=
                before[position] != incoming || after[position] != outgoing;
            before[position] = incoming;
            after[position] = outgoing;
        }
        if !changed {
            break;
        }
    }
    for (position, step) in steps.iter().enumerate() {
        if flow.reachable[position]
            && step.opcode == Opcode::XRestore64
            && !before[position].contains(&step.aux)
        {
            bail!(
                InvalidData,
                "record {} restores private slot {} without a reaching spill",
                body.record,
                step.aux
            );
        }
    }
    Ok(())
}

struct Placing<'a> {
    source: &'a Bodies,
    body: &'a Body,
    flow: &'a Flow,
    target: Target,
}

fn place(named: Placing<'_>) -> Result<Placement> {
    let Placing {
        source,
        body,
        flow,
        target,
    } = named;
    let mut graph = [RegisterSet::EMPTY; Register::WIDTH];
    let mut used = RegisterSet::EMPTY;
    for (position, step) in source.window(body).iter().enumerate() {
        if !flow.reachable[position] {
            continue;
        }
        let moved = flow.traffic[position];
        used = used.union(moved.reads).union(moved.writes);
        for simultaneous in [
            flow.arriving[position],
            flow.leaving[position].union(moved.writes),
            moved.reads.union(moved.writes),
        ] {
            for register in simultaneous.iter() {
                graph[usize::from(register.number())] = graph
                    [usize::from(register.number())]
                .union(simultaneous.without(register));
            }
        }
        if step.opcode == Opcode::PushFrameSave
            || step.opcode == Opcode::PopFrameRestore
        {
            polyasm_format::saved::banked(step.aux).ok_or_else(|| {
                error!(InvalidData, "invalid virtual callee-save mask")
            })?;
        }
    }
    let answers = return_values(body)?;
    let mut pinned = answers;
    // Call results arrive in the public low registers of the caller too.
    for (position, step) in source.window(body).iter().enumerate() {
        if crate::schema::schema(step.opcode).enters_a_record {
            pinned = pinned.union(flow.traffic[position].writes);
        }
    }
    if pinned
        .iter()
        .any(|register| !target.registers().contains(&register))
    {
        bail!(
            Unsupported,
            "the native return ABI has fewer simultaneous registers than this record returns"
        );
    }
    let frame_scratch =
        source
            .window(body)
            .iter()
            .enumerate()
            .any(|(position, step)| {
                flow.reachable[position]
                    && step
                        .opcode
                        .banks()
                        .slots()
                        .iter()
                        .zip(step.regs.iter())
                        .any(|(bank, register)| {
                            *bank == Some(Bank::Integer)
                                && *register == Some(STACK_POINTER)
                        })
            });
    let mut widest = usize::from(frame_scratch);
    for (position, step) in source.window(body).iter().enumerate() {
        if !flow.reachable[position]
            || crate::schema::schema(step.opcode).enters_a_record
        {
            continue;
        }
        let traffic = operands(step)?;
        let frame = step
            .opcode
            .banks()
            .slots()
            .iter()
            .zip(step.regs.iter())
            .any(|(bank, register)| {
                *bank == Some(Bank::Integer) && *register == Some(STACK_POINTER)
            });
        widest = widest.max(
            traffic.reads.union(traffic.writes).count().to_usize()
                + usize::from(frame),
        );
    }
    let mut scratch_count = usize::from(frame_scratch);
    let (colors, spilled, scratch) = loop {
        let registers = target.registers();
        let colors_end =
            registers.len().checked_sub(scratch_count).ok_or_else(|| {
                error!(
                    Unsupported,
                    "one opcode exceeds the native register file"
                )
            })?;
        let available = &registers[..colors_end];
        if pinned.iter().any(|register| !available.contains(&register)) {
            bail!(
                Unsupported,
                "native instruction scratch overlaps the required return ABI"
            );
        }
        let mut colors = [None; Register::WIDTH];
        let mut pending = used;
        for register in pinned.intersection(used).iter() {
            colors[usize::from(register.number())] = Some(register);
            pending = pending.without(register);
        }
        let mut spilled = RegisterSet::EMPTY;
        while !pending.is_empty() {
            let value = pending
                .iter()
                .max_by_key(|register| {
                    let neighbors = graph[usize::from(register.number())];
                    let occupied: BTreeSet<_> = neighbors
                        .iter()
                        .filter_map(|neighbor| {
                            colors[usize::from(neighbor.number())]
                        })
                        .collect();
                    (occupied.len(), neighbors.count())
                })
                .ok_or_else(|| {
                    error!(InvalidData, "allocation lost a pending register")
                })?;
            let occupied: BTreeSet<_> = graph[usize::from(value.number())]
                .iter()
                .filter_map(|neighbor| colors[usize::from(neighbor.number())])
                .collect();
            let color = available
                .iter()
                .copied()
                .find(|register| {
                    *register == value && !occupied.contains(register)
                })
                .or_else(|| {
                    available
                        .iter()
                        .copied()
                        .find(|register| !occupied.contains(register))
                });
            colors[usize::from(value.number())] = color;
            if color.is_none() {
                spilled = spilled.with(value);
            }
            pending = pending.without(value);
        }
        if spilled.is_empty() || scratch_count == widest {
            break (colors, spilled, registers[colors_end..].to_vec());
        }
        scratch_count = widest;
    };
    let mut occupied_slots = BTreeSet::new();
    for step in source.window(body) {
        if polyasm_format::spill::effect(step.opcode).is_some() {
            occupied_slots.insert(u16::try_from(step.aux).map_err(|_| {
                error!(InvalidData, "private slot identity exceeds u16")
            })?);
        }
    }
    let mut placement = Placement {
        colors,
        slots: [None; Register::WIDTH],
        scratch,
        inputs: Vec::new(),
        occupied_slots,
        call_slots: [None; Register::WIDTH],
        argument_slots: [None; Register::WIDTH],
    };
    for register in spilled.iter() {
        placement.slots[usize::from(register.number())] =
            Some(take_slot(&mut placement.occupied_slots)?);
    }
    let incoming = flow.arriving[0];
    let parameters = match target {
        Target::LinuxEbpf => &target.registers()[..5],
        Target::IndependentBpf => target.registers(),
        // A DPU record is entered by `bl` and its callers place at most the
        // four arguments `Call4` names into x0..x3.
        Target::Dpu => &target.registers()[..4],
    };
    if incoming.count().to_usize() > parameters.len() {
        bail!(
            Unsupported,
            "the native entry requires {} simultaneous input values but its call ABI has {} channels",
            incoming.count(),
            parameters.len()
        );
    }
    let mut channels = RegisterSet::EMPTY;
    for value in incoming.iter() {
        if parameters.contains(&value) {
            channels = channels.with(value);
            placement.inputs.push(Input {
                value,
                register: value,
            });
        }
    }
    for value in incoming.iter() {
        if !parameters.contains(&value) {
            let register = parameters
                .iter()
                .copied()
                .find(|register| !channels.contains(*register))
                .ok_or_else(|| {
                    error!(Unsupported, "native input channels are exhausted")
                })?;
            channels = channels.with(register);
            placement.inputs.push(Input { value, register });
        }
    }
    placement.inputs.sort_by_key(|input| input.value);
    Ok(placement)
}

fn take_slot(occupied: &mut BTreeSet<u16>) -> Result<Slot> {
    let index = (0..=u16::MAX)
        .find(|index| !occupied.contains(index))
        .ok_or_else(|| {
            error!(
                OutOfMemory,
                "all invocation-private slot identities are occupied"
            )
        })?;
    occupied.insert(index);
    Ok(Slot { index })
}

struct Rewriting<'a> {
    source: &'a Bodies,
    body: &'a Body,
    flow: &'a Flow,
    placement: Placement,
    callees: &'a [Placement],
    target: Target,
    inline_depth: u8,
}
struct Rewritten {
    steps: Vec<Step>,
    tables: Vec<Vec<Option<u32>>>,
    masks: Vec<u128>,
    calls: Vec<LocalCall>,
    record: Record,
}

fn rewrite(named: Rewriting<'_>) -> Result<Rewritten> {
    let Rewriting {
        source,
        body,
        flow,
        mut placement,
        callees,
        target,
        inline_depth,
    } = named;
    let mut output = Rewritten {
        steps: Vec::new(),
        tables: Vec::new(),
        masks: Vec::new(),
        calls: Vec::new(),
        record: Record {
            record: body.record,
            inputs: placement.inputs.clone(),
            peak_live_values: flow
                .arriving
                .iter()
                .chain(&flow.leaving)
                .map(|set| set.count())
                .max()
                .unwrap_or(0),
            renamed_values: Register::EVERY
                .iter()
                .filter(|register| {
                    placement.colors[usize::from(register.number())]
                        .is_some_and(|color| color != **register)
                })
                .count()
                .try_into()
                .unwrap_or(u32::MAX),
            spilled_values: placement
                .slots
                .iter()
                .filter(|slot| slot.is_some())
                .count()
                .try_into()
                .unwrap_or(u32::MAX),
            private_slots: 0,
            spills: 0,
            restores: 0,
        },
    };
    let mut incoming_moves = Vec::new();
    for input in &placement.inputs {
        let index = usize::from(input.value.number());
        if placement.colors[index] == Some(input.register) {
            continue;
        }
        let slot = match placement.slots[index] {
            Some(slot) => slot,
            None => take_slot(&mut placement.occupied_slots)?,
        };
        append(Appending {
            output: &mut output,
            step: spilled(Spilling {
                value: input.register,
                slot,
                site: body.pc,
            }),
            table: &[],
            mask: 0,
        });
        if let Some(answer) = placement.colors[index] {
            incoming_moves.push(Restoring {
                answer,
                slot,
                site: body.pc,
            });
        }
    }
    for restoring in incoming_moves {
        append(Appending {
            output: &mut output,
            step: restored(restoring),
            table: &[],
            mask: 0,
        });
    }
    let steps = source.window(body);
    // Pure register helpers can carry a frontend's reserved spill arena
    // without ever naming it. Native caller snapshots have their own private
    // slots, so that unobservable reservation need not consume Linux's small
    // combined call stack. Keep every frame that exposes an address or has an
    // operation outside this conservative register-only vocabulary.
    let unobserved_frame = target == Target::LinuxEbpf
        && steps.iter().all(|step| {
            !step.regs.contains(&Some(STACK_POINTER))
                && matches!(
                    step.opcode,
                    Opcode::Nop
                        | Opcode::Xmov
                        | Opcode::Xconst32
                        | Opcode::Xconst64
                        | Opcode::Bswap16
                        | Opcode::Bswap32
                        | Opcode::Bswap64
                        | Opcode::PushFrame
                        | Opcode::PopFrame
                        | Opcode::PushFrameSave
                        | Opcode::PopFrameRestore
                        | Opcode::StackAlloc32
                        | Opcode::StackFree32
                        | Opcode::Call
                        | Opcode::Call1
                        | Opcode::Call2
                        | Opcode::Call3
                        | Opcode::Call4
                        | ::polyasm_format::operator_rows!()
                        | Opcode::Ret
                        | Opcode::Trap
                )
        });
    let mut frame_slots = vec![[None; Register::WIDTH]; steps.len()];
    for (position, step) in steps.iter().enumerate() {
        if step.opcode == Opcode::PushFrameSave {
            for value in flow.traffic[position].reads.iter() {
                frame_slots[position][usize::from(value.number())] =
                    Some(take_slot(&mut placement.occupied_slots)?);
            }
        }
    }
    let mut positions = vec![0; steps.len()];
    let mut branches = Vec::new();
    let mut tables = Vec::new();
    for (position, source_step) in steps.iter().enumerate() {
        positions[position] = u32::try_from(output.steps.len())
            .map_err(|_| error!(OutOfMemory, "native step index overflow"))?;
        if !flow.reachable[position] {
            continue;
        }
        let mut step = source_step.clone();
        if unobserved_frame
            && matches!(
                step.opcode,
                Opcode::PushFrameSave
                    | Opcode::PopFrameRestore
                    | Opcode::StackAlloc32
                    | Opcode::StackFree32
            )
        {
            step.immediate = 0;
        }
        if crate::schema::schema(step.opcode).enters_a_record {
            let callee_record = source.entered(&step)?;
            let ordinal = source
                .bodies()
                .iter()
                .position(|body| body.record == callee_record)
                .ok_or_else(|| error!(InvalidData, "call has no allocation"))?;
            let callee = &callees[ordinal];
            let callee_body = &source.bodies()[ordinal];
            let expanded = if target == Target::LinuxEbpf
                && callee_body.answers.is_some_and(|answers| answers > 1)
            {
                let callee_flow = self::flow(Flowing {
                    source,
                    body: callee_body,
                    entries: &[],
                })?;
                Some(inlining::rewrite(Rewriting {
                    source,
                    body: callee_body,
                    flow: &callee_flow,
                    placement: callee.clone(),
                    callees,
                    target,
                    inline_depth: inline_depth + 1,
                })?)
            } else {
                None
            };
            let returned = flow.traffic[position].writes;
            let kept = RegisterSet::from_word(
                flow.leaving[position].word() & !returned.word(),
            );
            for value in kept.iter() {
                let index = usize::from(value.number());
                if let Some(register) = placement.colors[index] {
                    let slot = match placement.call_slots[index] {
                        Some(slot) => slot,
                        None => {
                            let slot =
                                take_slot(&mut placement.occupied_slots)?;
                            placement.call_slots[index] = Some(slot);
                            slot
                        }
                    };
                    append(Appending {
                        output: &mut output,
                        step: spilled(Spilling {
                            value: register,
                            slot,
                            site: step.pc,
                        }),
                        table: &[],
                        mask: 0,
                    });
                }
            }
            // Snapshot every argument before the first destination is changed.
            // Existing spills can themselves be the snapshot: they are private
            // to this caller and the callee cannot replace their contents.
            let mut arguments = Vec::new();
            for input in &callee.inputs {
                let argument = usize::from(input.value.number());
                let value = if argument < step.call_arguments() {
                    step.regs[argument].ok_or_else(|| {
                        error!(InvalidData, "missing explicit call argument")
                    })?
                } else {
                    input.value
                };
                let index = usize::from(value.number());
                let slot = if let Some(slot) = placement.slots[index] {
                    slot
                } else {
                    let register =
                        placement.colors[index].ok_or_else(|| {
                            error!(InvalidData, "call input has no placement")
                        })?;
                    let slot = match placement.argument_slots[index] {
                        Some(slot) => slot,
                        None => {
                            let slot =
                                take_slot(&mut placement.occupied_slots)?;
                            placement.argument_slots[index] = Some(slot);
                            slot
                        }
                    };
                    append(Appending {
                        output: &mut output,
                        step: spilled(Spilling {
                            value: register,
                            slot,
                            site: step.pc,
                        }),
                        table: &[],
                        mask: 0,
                    });
                    slot
                };
                arguments.push(Restoring {
                    answer: input.register,
                    slot,
                    site: step.pc,
                });
            }
            for restoring in arguments {
                append(Appending {
                    output: &mut output,
                    step: restored(restoring),
                    table: &[],
                    mask: 0,
                });
            }
            if target == Target::LinuxEbpf {
                // Only the callee's proven inputs cross this boundary. Every
                // live caller value already has a private snapshot above;
                // leave no unrelated caller frame pointer in a register the
                // callee could otherwise observe or return.
                for register in target.registers().iter().copied() {
                    if callee
                        .inputs
                        .iter()
                        .any(|input| input.register == register)
                    {
                        continue;
                    }
                    let mut cleared = source_step.clone();
                    cleared.opcode = Opcode::Xconst64;
                    cleared.regs = [None; SCHEMA_SLOTS];
                    cleared.regs[0] = Some(register);
                    cleared.target = None;
                    cleared.immediate = 0;
                    cleared.aux = 0;
                    cleared.step = 0;
                    append(Appending {
                        output: &mut output,
                        step: cleared,
                        table: &[],
                        mask: 0,
                    });
                }
            }
            if let Some(expanded) = expanded {
                inlining::append(inlining::Appending {
                    output: &mut output,
                    placement: &mut placement,
                    expanded,
                })?;
            } else {
                step.opcode = Opcode::Call;
                step.regs = [None; SCHEMA_SLOTS];
                output.calls.push(LocalCall {
                    position: output.steps.len(),
                    record: callee_record,
                });
                append(Appending {
                    output: &mut output,
                    step: step.clone(),
                    table: &[],
                    mask: 0,
                });
            }
            for value in kept.iter() {
                let index = usize::from(value.number());
                if let Some(answer) = placement.colors[index] {
                    let slot =
                        placement.call_slots[index].ok_or_else(|| {
                            error!(
                                InvalidData,
                                "caller live value has no snapshot"
                            )
                        })?;
                    append(Appending {
                        output: &mut output,
                        step: restored(Restoring {
                            answer,
                            slot,
                            site: step.pc,
                        }),
                        table: &[],
                        mask: 0,
                    });
                }
            }
            continue;
        }
        if step.opcode == Opcode::PushFrameSave {
            for value in flow.traffic[position].reads.iter() {
                let index = usize::from(value.number());
                let register = if let Some(register) = placement.colors[index] {
                    register
                } else {
                    let answer =
                        *placement.scratch.first().ok_or_else(|| {
                            error!(
                                Unsupported,
                                "saved bank needs a scratch register"
                            )
                        })?;
                    let slot = placement.slots[index].ok_or_else(|| {
                        error!(InvalidData, "saved bank value has no spill")
                    })?;
                    append(Appending {
                        output: &mut output,
                        step: restored(Restoring {
                            answer,
                            slot,
                            site: step.pc,
                        }),
                        table: &[],
                        mask: 0,
                    });
                    answer
                };
                let slot = frame_slots[position][index].ok_or_else(|| {
                    error!(InvalidData, "saved bank has no private snapshot")
                })?;
                append(Appending {
                    output: &mut output,
                    step: spilled(Spilling {
                        value: register,
                        slot,
                        site: step.pc,
                    }),
                    table: &[],
                    mask: 0,
                });
            }
            step.aux = 0;
            append(Appending {
                output: &mut output,
                step,
                table: &[],
                mask: 0,
            });
            continue;
        }
        if step.opcode == Opcode::PopFrameRestore {
            step.aux = 0;
            append(Appending {
                output: &mut output,
                step: step.clone(),
                table: &[],
                mask: 0,
            });
            if let Some(origin) = flow.frame_origins[position] {
                for value in flow.frame_restores[position].iter() {
                    let index = usize::from(value.number());
                    let answer = match placement.colors[index] {
                        Some(answer) => answer,
                        None => {
                            *placement.scratch.first().ok_or_else(|| {
                                error!(
                                    Unsupported,
                                    "restored bank needs a scratch register"
                                )
                            })?
                        }
                    };
                    let slot = frame_slots[origin][index].ok_or_else(|| {
                        error!(
                            InvalidData,
                            "restored bank has no saved snapshot"
                        )
                    })?;
                    append(Appending {
                        output: &mut output,
                        step: restored(Restoring {
                            answer,
                            slot,
                            site: step.pc,
                        }),
                        table: &[],
                        mask: 0,
                    });
                    if let Some(slot) = placement.slots[index] {
                        append(Appending {
                            output: &mut output,
                            step: spilled(Spilling {
                                value: answer,
                                slot,
                                site: step.pc,
                            }),
                            table: &[],
                            mask: 0,
                        });
                    }
                }
            }
            continue;
        }
        let moved = operands(&step)?;
        let mut local = placement.colors;
        let required = moved.reads.union(moved.writes);
        let mut scratch = placement.scratch.iter().copied();
        for value in required.iter() {
            let index = usize::from(value.number());
            if local[index].is_some() {
                continue;
            }
            let register = scratch.next().ok_or_else(|| error!(Unsupported, "one native instruction requires more simultaneous scratch operands than its target holds"))?;
            local[index] = Some(register);
            if moved.reads.contains(value) {
                let slot = placement.slots[index].ok_or_else(|| {
                    error!(InvalidData, "spilled read has no private slot")
                })?;
                append(Appending {
                    output: &mut output,
                    step: restored(Restoring {
                        answer: register,
                        slot,
                        site: step.pc,
                    }),
                    table: &[],
                    mask: 0,
                });
            }
        }
        for (slot, bank) in step.opcode.banks().slots().iter().enumerate() {
            if *bank != Some(Bank::Integer) {
                continue;
            }
            let value = step.regs[slot].ok_or_else(|| {
                error!(InvalidData, "missing integer register")
            })?;
            if value == STACK_POINTER {
                let register = scratch.next().ok_or_else(|| error!(Unsupported, "the native frame address requires another instruction register"))?;
                let mut address = source_step.clone();
                address.opcode = Opcode::XmovFp;
                address.regs = [None; SCHEMA_SLOTS];
                address.regs[0] = Some(register);
                address.target = None;
                address.immediate = 0;
                address.aux = 0;
                address.step = 0;
                append(Appending {
                    output: &mut output,
                    step: address,
                    table: &[],
                    mask: 0,
                });
                step.regs[slot] = Some(register);
            } else {
                step.regs[slot] =
                    Some(local[usize::from(value.number())].ok_or_else(
                        || error!(InvalidData, "integer value was not placed"),
                    )?);
            }
        }
        if step.opcode.operand_layout()
            == polyasm_format::executable::OperandLayout::SteppedTarget
        {
            let value = source_step.regs[0].ok_or_else(|| {
                error!(InvalidData, "stepped branch lacks its accumulator")
            })?;
            if let Some(slot) = placement.slots[usize::from(value.number())] {
                let answer =
                    local[usize::from(value.number())].ok_or_else(|| {
                        error!(InvalidData, "stepped result lost placement")
                    })?;
                let at = output.steps.len();
                let target = source_step.target.ok_or_else(|| {
                    error!(InvalidData, "stepped branch has no target")
                })?;
                step.target = Some(u32::try_from(at + 3).map_err(|_| {
                    error!(OutOfMemory, "stepped branch expansion overflow")
                })?);
                append(Appending {
                    output: &mut output,
                    step: step.clone(),
                    table: &[],
                    mask: 0,
                });
                append(Appending {
                    output: &mut output,
                    step: spilled(Spilling {
                        value: answer,
                        slot,
                        site: step.pc,
                    }),
                    table: &[],
                    mask: 0,
                });
                let mut jump = step.clone();
                jump.opcode = Opcode::Jump;
                jump.regs = [None; SCHEMA_SLOTS];
                jump.aux = 0;
                jump.step = 0;
                branches.push((output.steps.len(), position + 1));
                append(Appending {
                    output: &mut output,
                    step: jump.clone(),
                    table: &[],
                    mask: 0,
                });
                append(Appending {
                    output: &mut output,
                    step: spilled(Spilling {
                        value: answer,
                        slot,
                        site: step.pc,
                    }),
                    table: &[],
                    mask: 0,
                });
                branches.push((
                    output.steps.len(),
                    target
                        .checked_sub(body.first)
                        .ok_or_else(|| {
                            error!(
                                InvalidData,
                                "stepped branch precedes its body"
                            )
                        })?
                        .to_usize(),
                ));
                append(Appending {
                    output: &mut output,
                    step: jump,
                    table: &[],
                    mask: 0,
                });
                continue;
            }
        }
        let at = output.steps.len();
        if step.opcode == Opcode::BrTable32 {
            tables.push((at, source.table(source_step).to_vec()));
        } else if let Some(target) = step.target {
            branches.push((
                at,
                target
                    .checked_sub(body.first)
                    .ok_or_else(|| {
                        error!(InvalidData, "branch precedes its body")
                    })?
                    .to_usize(),
            ));
        }
        append(Appending {
            output: &mut output,
            step: step.clone(),
            table: &[],
            mask: source.mask_of(source_step).unwrap_or(0),
        });
        {
            for value in moved.writes.iter() {
                if let Some(slot) = placement.slots[usize::from(value.number())]
                {
                    append(Appending {
                        output: &mut output,
                        step: spilled(Spilling {
                            value: local[usize::from(value.number())]
                                .ok_or_else(|| {
                                    error!(
                                        InvalidData,
                                        "spilled definition has no placement"
                                    )
                                })?,
                            slot,
                            site: step.pc,
                        }),
                        table: &[],
                        mask: 0,
                    });
                }
            }
        }
    }
    for (at, destination) in branches {
        output.steps[at].target =
            Some(*positions.get(destination).ok_or_else(|| {
                error!(InvalidData, "allocated branch lost its destination")
            })?);
    }
    for (at, arms) in tables {
        output.tables[at] = arms
            .iter()
            .map(|arm| {
                arm.and_then(|arm| positions.get(arm.to_usize()).copied())
            })
            .collect();
    }
    output.record.private_slots = u32::try_from(placement.occupied_slots.len())
        .map_err(|_| {
            error!(InvalidData, "the private slots outnumber a record's count")
        })?;
    Ok(output)
}

struct Appending<'a> {
    output: &'a mut Rewritten,
    step: Step,
    table: &'a [Option<u32>],
    mask: u128,
}
fn append(named: Appending<'_>) {
    let Appending {
        output,
        step,
        table,
        mask,
    } = named;
    output.record.spills += u32::from(step.opcode == Opcode::XSpill64);
    output.record.restores += u32::from(step.opcode == Opcode::XRestore64);
    output.steps.push(step);
    output.tables.push(table.to_vec());
    output.masks.push(mask);
}

struct Spilling {
    value: Register,
    slot: Slot,
    site: u32,
}
fn spilled(named: Spilling) -> Step {
    let Spilling { value, slot, site } = named;
    let mut regs = [None; SCHEMA_SLOTS];
    regs[0] = Some(value);
    Step {
        opcode: Opcode::XSpill64,
        regs,
        immediate: 0,
        aux: u32::from(slot.index),
        target_index: 0,
        target_offset: 0,
        step: 0,
        target: None,
        address: 0,
        address_resolved: false,
        table: 0,
        table_len: 0,
        mask: 0,
        live: true,
        landed: false,
        pc: site,
    }
}
struct Restoring {
    answer: Register,
    slot: Slot,
    site: u32,
}
fn restored(named: Restoring) -> Step {
    let Restoring { answer, slot, site } = named;
    let mut regs = [None; SCHEMA_SLOTS];
    regs[0] = Some(answer);
    Step {
        opcode: Opcode::XRestore64,
        regs,
        immediate: 0,
        aux: u32::from(slot.index),
        target_index: 0,
        target_offset: 0,
        step: 0,
        target: None,
        address: 0,
        address_resolved: false,
        table: 0,
        table_len: 0,
        mask: 0,
        live: true,
        landed: false,
        pc: site,
    }
}
