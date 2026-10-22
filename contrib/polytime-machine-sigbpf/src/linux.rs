// SPDX-License-Identifier: GPL-2.0-or-later
//! Independent admission of Linux instruction images and explicit policy gaps.
//!
//! The caller supplies the program kind, flags, loading privilege, and expected
//! attachment type and loaded map descriptors. An
//! unsupported effect retains its own outcome, separate from a demonstrated
//! instruction violation. The kernel's decision never enters this analysis.
//! BTF field semantics, helper effects, and additional context policies retain
//! an explicit coverage outcome. `Accepted` describes the implemented policy
//! and instruction semantics; whole-kernel compatibility has its own input
//! scope.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec,
    vec::Vec,
};

#[derive(Clone, Copy, Debug)]
pub struct Profile {
    pub program_type: u32,
    pub flags: u32,
    /// CAP_PERFMON or CAP_SYS_ADMIN for pointer leakage and stack policy.
    pub privileged: bool,
    /// CAP_BPF or CAP_SYS_ADMIN, independently of CAP_PERFMON.
    pub bpf_capable: bool,
    /// Recurrent state records, ancestry links, and pending paths.
    pub state_limit: usize,
    /// Total interpreted abstract instructions, including straight-line code.
    pub step_limit: usize,
}

#[derive(Clone, Copy, Debug)]
pub enum StackMode {
    Jit,
    Interpreter,
}

/// Properties of an existing map held for the duration of admission and
/// loading. The caller resolves descriptors in the submitting process's
/// descriptor table. Map creation errors and descriptor lifetime belong to that
/// caller.
#[derive(Clone, Debug)]
pub struct MapInfo {
    pub fd: i32,
    /// Kernel map ID shared by every descriptor of the same live object.
    pub id: Option<u32>,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
    pub btf_value_type_id: u32,
    pub ifindex: u32,
    pub extra: u64,
    pub exclusive_program: bool,
    /// The loader supplies the map's observed freeze state. An unknown state
    /// keeps read-only program access outside the implemented policy.
    pub frozen: Option<bool>,
    /// A frozen, single-element array's bytes, held stable by its map owner.
    pub contents: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Accepted,
    Rejected,
    Unsupported,
    Resource,
}

#[derive(Clone, Copy, Debug)]
pub struct Decision {
    pub disposition: Disposition,
    pub instruction: usize,
    pub reason: &'static str,
    pub states: usize,
}

#[derive(Clone, Copy, Debug)]
struct Instruction {
    code: u8,
    dst: usize,
    src: usize,
    off: i16,
    imm: i32,
}
impl Instruction {
    fn read(b: &[u8]) -> Self {
        Self {
            code: b[0],
            dst: (b[1] & 15) as usize,
            src: (b[1] >> 4) as usize,
            off: i16::from_le_bytes([b[2], b[3]]),
            imm: i32::from_le_bytes(b[4..8].try_into().unwrap()),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Value {
    Unset,
    Scalar(Option<u64>),
    Context(i64),
    Stack { frame: usize, offset: i64 },
    Packet { metadata: bool, offset: i64 },
    PacketEnd,
    Map(usize),
    MapValue { map: usize, offset: i64 },
}
impl Value {
    fn scalar(self) -> Option<Option<u64>> {
        if let Self::Scalar(v) = self {
            Some(v)
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct State {
    pc: usize,
    regs: [Value; 11],
    frames: Vec<Frame>,
    packet_ranges: [u32; 2],
    packet_limits: [i64; 2],
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Frame {
    function: usize,
    return_pc: usize,
    saved: [Value; 4],
    // 0..255: constant byte; 256: initialized scalar; 257: uninitialized.
    stack: [u16; 512],
    spills: BTreeMap<usize, Value>,
}

impl Frame {
    fn new(function: usize, return_pc: usize, saved: [Value; 4]) -> Self {
        Self {
            function,
            return_pc,
            saved,
            stack: [257; 512],
            spills: BTreeMap::new(),
        }
    }
}

fn reject(pc: usize, reason: &'static str) -> Decision {
    Decision {
        disposition: Disposition::Rejected,
        instruction: pc,
        reason,
        states: 0,
    }
}
fn unsupported(pc: usize, reason: &'static str) -> Decision {
    Decision {
        disposition: Disposition::Unsupported,
        instruction: pc,
        reason,
        states: 0,
    }
}
fn target(pc: usize, delta: i64, n: usize) -> Result<usize, Decision> {
    let destination = pc as i64 + 1 + delta;
    if destination < 0 || destination >= n as i64 {
        Err(reject(pc, "branch outside instruction image"))
    } else {
        Ok(destination as usize)
    }
}

/// Classifies an exact little-endian Linux BPF image with JIT stack accounting.
pub fn admit(image: &[u8], profile: Profile) -> Decision {
    admit_with_stack_mode(image, profile, StackMode::Jit)
}

/// Selects the loading kernel's JIT or interpreter stack accounting explicitly.
pub fn admit_with_stack_mode(
    image: &[u8],
    profile: Profile,
    stack_mode: StackMode,
) -> Decision {
    admit_with_attach_type(image, profile, stack_mode, 0)
}

/// Includes the original BPF_PROG_LOAD expected_attach_type. Zero preserves
/// Linux's default socket-create attachment for CGROUP_SOCK programs.
pub fn admit_with_attach_type(
    image: &[u8],
    profile: Profile,
    stack_mode: StackMode,
    expected_attach_type: u32,
) -> Decision {
    admission(image, profile, stack_mode, expected_attach_type, None)
}

/// Supplies the complete live map descriptor table for pseudo-FD operands.
/// An empty table establishes that every referenced map descriptor is invalid.
pub fn admit_with_maps(
    image: &[u8],
    profile: Profile,
    stack_mode: StackMode,
    expected_attach_type: u32,
    maps: &[MapInfo],
) -> Decision {
    admission(image, profile, stack_mode, expected_attach_type, Some(maps))
}

fn admission(
    image: &[u8],
    profile: Profile,
    stack_mode: StackMode,
    expected_attach_type: u32,
    maps: Option<&[MapInfo]>,
) -> Decision {
    match analyze(image, profile, stack_mode, expected_attach_type, maps) {
        Ok(states) => Decision {
            disposition: Disposition::Accepted,
            instruction: 0,
            reason: "all reachable states admitted",
            states,
        },
        Err(d) => d,
    }
}

fn analyze(
    image: &[u8],
    profile: Profile,
    stack_mode: StackMode,
    expected_attach_type: u32,
    maps: Option<&[MapInfo]>,
) -> Result<usize, Decision> {
    if image.is_empty() || image.len() % 8 != 0 {
        return Err(reject(0, "instruction image length"));
    }
    let n = image.len() / 8;
    if n > 1_000_000 || (!profile.bpf_capable && n > 4096) {
        return Err(reject(0, "instruction count limit"));
    }
    let insns = image
        .chunks_exact(8)
        .map(Instruction::read)
        .collect::<Vec<_>>();
    let mut landing = vec![true; n];
    let mut function_entries = BTreeSet::from([0]);
    let mut metadata_operand = None;
    let mut pc = 0;
    while pc < n {
        let i = insns[pc];
        let class = i.code & 7;
        let op = i.code & 0xf0;
        let reg = i.code & 8 != 0;
        if (i.code == 0x18 && matches!(i.src, 3 | 5 | 6))
            || (i.code == 0x85 && i.src == 2)
        {
            metadata_operand.get_or_insert(pc);
        }
        if !profile.bpf_capable
            && ((i.code == 0x18 && i.src == 4)
                || (i.code == 0x85 && [1, 2].contains(&i.src)))
        {
            return Err(reject(pc, "function loading requires BPF capability"));
        }
        if (i.code == 0x85 && i.src == 1) || (i.code == 0x18 && i.src == 4) {
            function_entries.insert(target(pc, i.imm as i64, n)?);
            if function_entries.len() > 256 {
                return Err(reject(pc, "function count limit"));
            }
        }
        if i.dst > 10 || i.src > 10 {
            return Err(reject(pc, "register index"));
        }
        if i.code == 0x18 {
            if pc + 1 >= n {
                return Err(reject(pc, "wide immediate continuation"));
            }
            let second = insns[pc + 1];
            if i.off != 0
                || second.code != 0
                || second.dst != 0
                || second.src != 0
                || second.off != 0
            {
                return Err(reject(pc, "wide immediate reserved fields"));
            }
            if i.dst == 10 {
                return Err(reject(pc, "write to frame pointer"));
            }
            if i.src > 6 || (matches!(i.src, 1 | 5) && second.imm != 0) {
                return Err(reject(pc, "pseudo immediate encoding"));
            }
            landing[pc + 1] = false;
            pc += 2;
            continue;
        }
        match class {
            4 | 7 => {
                if op > 0xd0 {
                    return Err(reject(pc, "arithmetic opcode"));
                }
                if i.dst == 10 {
                    return Err(reject(pc, "write to frame pointer"));
                }
                let fields = match op {
                    0x80 => !reg && i.src == 0 && i.off == 0 && i.imm == 0,
                    0xd0 => {
                        i.src == 0
                            && i.off == 0
                            && [16, 32, 64].contains(&i.imm)
                            && (class == 4 || !reg)
                    }
                    0xb0 => {
                        if reg {
                            i.imm == 0
                                && ([0, 8, 16].contains(&i.off)
                                    || (class == 7 && i.off == 32))
                        } else {
                            i.src == 0 && i.off == 0
                        }
                    }
                    _ => {
                        (if reg { i.imm == 0 } else { i.src == 0 })
                            && (i.off == 0
                                || (i.off == 1 && [0x30, 0x90].contains(&op)))
                    }
                };
                if !fields {
                    return Err(reject(pc, "arithmetic reserved fields"));
                }
                if !reg && [0x30, 0x90].contains(&op) && i.imm == 0 {
                    return Err(reject(pc, "immediate division by zero"));
                }
                if !reg
                    && [0x60, 0x70, 0xc0].contains(&op)
                    && !(0..if class == 7 { 64 } else { 32 }).contains(&i.imm)
                {
                    return Err(reject(pc, "immediate shift width"));
                }
            }
            1 if [0x60, 0x80].contains(&(i.code & 0xe0)) => {
                if i.imm != 0
                    || i.dst == 10
                    || (i.code & 0xe0 == 0x80 && i.code & 0x18 == 0x18)
                {
                    return Err(reject(pc, "load reserved fields"));
                }
            }
            2 | 3 if i.code & 0xe0 == 0x60 => {
                if (class == 2 && i.src != 0) || (class == 3 && i.imm != 0) {
                    return Err(reject(pc, "store reserved fields"));
                }
            }
            3 if i.code & 0xe0 == 0xc0 => {
                if ![
                    0, 1, 0x40, 0x41, 0x50, 0x51, 0xa0, 0xa1, 0xe1, 0xf1,
                    0x100, 0x110,
                ]
                .contains(&i.imm)
                {
                    return Err(reject(pc, "atomic operation"));
                }
                if i.imm < 0x100 && ![0, 0x18].contains(&(i.code & 0x18)) {
                    return Err(reject(pc, "atomic operand width"));
                }
                if (i.imm == 0x100 && i.dst == 10)
                    || (i.imm < 0x100
                        && i.imm & 1 != 0
                        && i.imm != 0xf1
                        && i.src == 10)
                {
                    return Err(reject(pc, "write to frame pointer"));
                }
            }
            5 | 6 => {
                if op == 0x90 {
                    if class != 5
                        || reg
                        || i.src != 0
                        || i.dst != 0
                        || i.off != 0
                        || i.imm != 0
                    {
                        return Err(reject(pc, "exit reserved fields"));
                    }
                } else if op == 0x80 {
                    if class != 5
                        || reg
                        || i.dst != 0
                        || (i.src != 2 && i.off != 0)
                        || i.src > 2
                    {
                        return Err(reject(pc, "call reserved fields"));
                    }
                } else if op == 0 {
                    if reg
                        || i.dst != 0
                        || i.src != 0
                        || (class == 5 && i.imm != 0)
                        || (class == 6 && i.off != 0)
                    {
                        return Err(reject(pc, "jump reserved fields"));
                    }
                } else if op > 0xd0
                    || (reg && i.imm != 0)
                    || (!reg && i.src != 0)
                {
                    return Err(reject(
                        pc,
                        "conditional branch reserved fields",
                    ));
                }
            }
            0 if [0x20, 0x28, 0x30, 0x40, 0x48, 0x50].contains(&i.code) => {}
            _ => return Err(reject(pc, "unknown instruction")),
        }
        pc += 1;
    }
    if ![0x95, 0x05, 0x06].contains(&insns[n - 1].code) {
        return Err(reject(
            n - 1,
            "last instruction must terminate a control-flow block",
        ));
    }
    let starts = function_entries.into_iter().collect::<Vec<_>>();
    let function_at = |pc| starts.partition_point(|&start| start <= pc) - 1;
    let mut calls = vec![Vec::new(); starts.len()];
    for (function, &start) in starts.iter().enumerate() {
        if !landing[start] {
            return Err(reject(start, "function starts inside wide immediate"));
        }
        let end = starts.get(function + 1).copied().unwrap_or(n);
        if ![0x95, 0x05, 0x06].contains(&insns[end - 1].code) {
            return Err(reject(end - 1, "function fallthrough"));
        }
        for pc in start..end {
            if !landing[pc] {
                continue;
            }
            let i = insns[pc];
            if i.code == 0x85 && i.src == 1 {
                let callee = function_at(target(pc, i.imm as i64, n)?);
                if !calls[function].contains(&callee) {
                    calls[function].push(callee);
                }
            }
            if [5, 6].contains(&(i.code & 7))
                && ![0x80, 0x90].contains(&(i.code & 0xf0))
            {
                let delta = if i.code == 0x06 {
                    i.imm as i64
                } else {
                    i.off as i64
                };
                let destination = target(pc, delta, n)?;
                if destination < start || destination >= end {
                    return Err(reject(pc, "branch crosses function boundary"));
                }
            }
        }
    }
    // Child-first order bounds every static call path, including calls on
    // branches later removed by scalar propagation.
    let order = call_order(&calls, &starts)?;
    let mut call_depths = vec![1usize; starts.len()];
    for &function in &order {
        for &callee in &calls[function] {
            call_depths[function] =
                call_depths[function].max(call_depths[callee] + 1);
        }
        if call_depths[function] > 8 {
            return Err(reject(starts[function], "call frame limit"));
        }
    }
    let mut reached = vec![false; n];
    let mut edges = vec![Vec::new(); n];
    let mut queue = vec![0];
    while let Some(pc) = queue.pop() {
        if !landing[pc] {
            return Err(reject(pc, "branch into wide immediate"));
        }
        if reached[pc] {
            continue;
        }
        reached[pc] = true;
        let i = insns[pc];
        let class = i.code & 7;
        let op = i.code & 0xf0;
        if i.code == 0x95 {
            continue;
        }
        if (class == 5 || class == 6) && op != 0x80 {
            let delta = if i.code == 0x06 {
                i.imm as i64
            } else {
                i.off as i64
            };
            let destination = target(pc, delta, n)?;
            edges[pc].push(destination);
            queue.push(destination);
            if op == 0 {
                continue;
            }
        }
        if (i.code == 0x85 && i.src == 1) || (i.code == 0x18 && i.src == 4) {
            let destination = target(pc, i.imm as i64, n)?;
            edges[pc].push(destination);
            queue.push(destination);
        }
        let next = pc + if i.code == 0x18 { 2 } else { 1 };
        if next >= n {
            return Err(reject(pc, "control flow leaves instruction image"));
        }
        edges[pc].push(next);
        queue.push(next);
    }
    if let Some(pc) = (0..n).find(|&i| landing[i] && !reached[i]) {
        return Err(reject(pc, "unreachable instruction"));
    }
    if !profile.bpf_capable {
        let mut color = vec![0u8; n];
        let mut walk = vec![(0, false)];
        while let Some((pc, closing)) = walk.pop() {
            if closing {
                color[pc] = 2;
                continue;
            }
            if color[pc] == 1 {
                return Err(reject(pc, "unprivileged control-flow cycle"));
            }
            if color[pc] == 2 {
                continue;
            }
            color[pc] = 1;
            walk.push((pc, true));
            for &destination in edges[pc].iter().rev() {
                walk.push((destination, false));
            }
        }
    }
    let mut recurrent = vec![false; n];
    for (source, destinations) in edges.iter().enumerate() {
        for &destination in destinations {
            if destination <= source {
                recurrent[destination] = true;
            }
        }
    }
    if ![1, 3, 4, 6, 8, 9, 14, 18].contains(&profile.program_type) {
        return Err(unsupported(0, "program context policy"));
    }
    let attach_type = if profile.program_type == 9 && expected_attach_type == 0
    {
        2
    } else {
        expected_attach_type
    };
    let attachment_allowed = match profile.program_type {
        8 => matches!(attach_type, 0 | 1),
        9 => matches!(attach_type, 2 | 12 | 13 | 34),
        18 => {
            matches!(attach_type, 8..=11 | 14 | 15 | 19 | 20 | 29..=32 | 49..=53)
        }
        _ => true,
    };
    if !attachment_allowed {
        return Err(reject(0, "program attachment type"));
    }
    if profile.flags & !15 != 0 {
        return Err(unsupported(0, "program loading flags"));
    }
    // These operands resolve during loading, including those on paths removed
    // by constant propagation. Their metadata belongs to the loading profile.
    if let Some(pc) = metadata_operand {
        return Err(unsupported(pc, "map or BTF loading metadata"));
    }
    let mut relocated = BTreeMap::new();
    let mut used_maps = BTreeSet::new();
    let mut unidentified_maps = BTreeSet::new();
    for (pc, i) in insns.iter().enumerate() {
        if !landing[pc] || i.code != 0x18 || !matches!(i.src, 1 | 2) {
            continue;
        }
        let maps =
            maps.ok_or_else(|| unsupported(pc, "map loading metadata"))?;
        let mut candidates =
            maps.iter().enumerate().filter(|(_, m)| m.fd == i.imm);
        let (index, map) = candidates
            .next()
            .ok_or_else(|| reject(pc, "map descriptor"))?;
        if candidates.next().is_some() {
            return Err(unsupported(pc, "ambiguous map descriptor metadata"));
        }
        let index = if let Some(id) = map.id.filter(|&id| id != 0) {
            used_maps.insert(id);
            maps.iter().position(|m| m.id == Some(id)).unwrap()
        } else {
            unidentified_maps.insert(index);
            index
        };
        if used_maps.len() + unidentified_maps.len() > 64 {
            return Err(if unidentified_maps.is_empty() {
                reject(pc, "map count limit")
            } else {
                unsupported(pc, "map identity for loading limit")
            });
        }
        if map.btf_value_type_id != 0
            || map.ifindex != 0
            || map.extra != 0
            || map.exclusive_program
        {
            return Err(unsupported(pc, "map loading attachment semantics"));
        }
        if !matches!(map.map_type, 1 | 2 | 5 | 6 | 9 | 10) {
            return Err(unsupported(pc, "map kind loading policy"));
        }
        let value = if i.src == 1 {
            Value::Map(index)
        } else {
            if map.map_type != 2 {
                return Err(unsupported(
                    pc,
                    "map-specific direct value loading",
                ));
            }
            let offset = insns[pc + 1].imm as u32;
            if map.max_entries != 1 || offset >= map.value_size {
                return Err(reject(pc, "direct map value relocation bounds"));
            }
            Value::MapValue {
                map: index,
                offset: offset as i64,
            }
        };
        relocated.insert(pc, value);
    }
    let mut state = State {
        pc: 0,
        regs: [Value::Unset; 11],
        frames: vec![Frame::new(0, 0, [Value::Unset; 4])],
        packet_ranges: [0; 2],
        packet_limits: [i64::MAX; 2],
    };
    state.regs[1] = Value::Context(0);
    state.regs[10] = Value::Stack {
        frame: 0,
        offset: 0,
    };
    let mut stack_depths = vec![0usize; starts.len()];
    let mut pending = vec![(state, None)];
    let mut seen = BTreeMap::new();
    let mut ancestry: Vec<(usize, Option<usize>)> = Vec::new();
    let mut access_kinds = vec![0u8; n];
    let mut completed = 0;
    let mut steps = 0;
    while let Some((mut state, mut parent)) = pending.pop() {
        if state
            .packet_ranges
            .iter()
            .zip(&state.packet_limits)
            .any(|(&lower, &upper)| lower as i64 > upper)
        {
            continue;
        }
        let pc = state.pc;
        if seen.len() + ancestry.len() + pending.len() >= profile.state_limit
            || steps >= profile.step_limit
        {
            return Err(Decision {
                disposition: Disposition::Resource,
                instruction: pc,
                reason: if steps >= profile.step_limit {
                    "instruction work limit"
                } else {
                    "state limit"
                },
                states: steps,
            });
        }
        steps += 1;
        if recurrent[pc] {
            let next_id = seen.len();
            let id = *seen.entry(state.clone()).or_insert(next_id);
            let mut ancestor = parent;
            while let Some(index) = ancestor {
                let (earlier, predecessor) = ancestry[index];
                if earlier == id {
                    return Err(unsupported(
                        pc,
                        "recurrent state requires a termination argument",
                    ));
                }
                ancestor = predecessor;
            }
            ancestry.push((id, parent));
            parent = Some(ancestry.len() - 1);
        }
        let i = insns[pc];
        let class = i.code & 7;
        let op = i.code & 0xf0;
        let reg = i.code & 8 != 0;
        let wide = class == 7;
        let read = |r: usize| {
            if state.regs[r] == Value::Unset {
                Err(reject(pc, "uninitialized register"))
            } else {
                Ok(state.regs[r])
            }
        };
        let mut next = pc + 1;
        if i.code == 0x18 {
            if let Some(value) = relocated.get(&pc) {
                state.regs[i.dst] = *value;
            } else if i.src != 0 {
                return Err(unsupported(
                    pc,
                    "relocated map, function, or BTF operand",
                ));
            } else {
                state.regs[i.dst] = Value::Scalar(Some(
                    i.imm as u32 as u64
                        | ((insns[pc + 1].imm as u32 as u64) << 32),
                ));
            }
            next += 1;
        } else if class == 4 || class == 7 {
            let source = if reg && op != 0xd0 {
                read(i.src)?
            } else {
                Value::Scalar(Some(i.imm as i64 as u64))
            };
            if op == 0xb0 {
                state.regs[i.dst] = match source {
                    Value::Scalar(value) => Value::Scalar(value.map(|v| {
                        let v = match i.off {
                            8 => v as i8 as i64 as u64,
                            16 => v as i16 as i64 as u64,
                            32 => v as i32 as i64 as u64,
                            _ => v,
                        };
                        if wide { v } else { v as u32 as u64 }
                    })),
                    value if wide && i.off == 0 => value,
                    _ => {
                        if profile.privileged {
                            return Err(unsupported(
                                pc,
                                "privileged partial pointer arithmetic",
                            ));
                        } else {
                            return Err(reject(pc, "partial pointer copy"));
                        }
                    }
                };
            } else {
                let destination = read(i.dst)?;
                match (destination.scalar(), source.scalar()) {
                    (Some(a), Some(b)) => {
                        state.regs[i.dst] = Value::Scalar(match (a, b) {
                            (Some(a), Some(b)) => Some(arithmetic(a, b, i)),
                            _ if reg
                                && i.src == i.dst
                                && [0x10, 0xa0].contains(&op) =>
                            {
                                Some(0)
                            }
                            _ if op == 0x50 && b == Some(0) => Some(0),
                            _ => None,
                        })
                    }
                    (None, Some(Some(b)))
                        if wide && [0, 0x10].contains(&op) =>
                    {
                        let delta = if op == 0 {
                            b as i64
                        } else {
                            (b as i64).wrapping_neg()
                        };
                        state.regs[i.dst] = match destination {
                            Value::MapValue { map, offset } => {
                                let result = offset
                                    .checked_add(delta)
                                    .ok_or_else(|| {
                                        reject(
                                            pc,
                                            "pointer arithmetic overflow",
                                        )
                                    })?;
                                if [b as i64, offset, result]
                                    .iter()
                                    .any(|&v| v <= -(1 << 29) || v >= 1 << 29)
                                {
                                    return Err(reject(
                                        pc,
                                        "map pointer arithmetic range",
                                    ));
                                }
                                if !profile.privileged
                                    && (result < 0
                                        || result
                                            >= maps.unwrap()[map].value_size
                                                as i64)
                                {
                                    return Err(reject(
                                        pc,
                                        "unprivileged map pointer bounds",
                                    ));
                                }
                                Value::MapValue {
                                    map,
                                    offset: result,
                                }
                            }
                            Value::Map(map) if op == 0 && delta == 0 => {
                                Value::Map(map)
                            }
                            Value::Stack { frame, offset } => Value::Stack {
                                frame,
                                offset: offset.checked_add(delta).ok_or_else(
                                    || {
                                        reject(
                                            pc,
                                            "pointer arithmetic overflow",
                                        )
                                    },
                                )?,
                            },
                            Value::Context(offset) => Value::Context(
                                offset.checked_add(delta).ok_or_else(|| {
                                    reject(pc, "pointer arithmetic overflow")
                                })?,
                            ),
                            Value::Packet { metadata, offset } => {
                                let offset = offset
                                    .checked_add(delta)
                                    .ok_or_else(|| {
                                        reject(
                                            pc,
                                            "pointer arithmetic overflow",
                                        )
                                    })?;
                                if !(-(1 << 29)..(1 << 29)).contains(&offset) {
                                    return Err(unsupported(
                                        pc,
                                        "packet pointer arithmetic range",
                                    ));
                                }
                                Value::Packet { metadata, offset }
                            }
                            _ => {
                                return Err(unsupported(
                                    pc,
                                    "pointer arithmetic",
                                ));
                            }
                        };
                    }
                    _ => return Err(unsupported(pc, "pointer arithmetic")),
                }
            }
        } else if (class == 1 || class == 2 || class == 3)
            && [0x60, 0x80].contains(&(i.code & 0xe0))
        {
            let width = match i.code & 0x18 {
                0 => 4,
                8 => 2,
                16 => 1,
                _ => 8,
            };
            let base = read(if class == 1 { i.src } else { i.dst })?;
            let kind = if matches!(base, Value::Context(_)) {
                1
            } else {
                2
            };
            if access_kinds[pc] != 0 && access_kinds[pc] != kind {
                return Err(reject(
                    pc,
                    "memory instruction mixes context and ordinary pointers",
                ));
            }
            access_kinds[pc] = kind;
            if let Value::MapValue { map, offset } = base {
                let offset = offset
                    .checked_add(i.off as i64)
                    .ok_or_else(|| reject(pc, "map offset overflow"))?;
                let map = &maps.unwrap()[map];
                let value = if class == 3 {
                    Some(read(i.src)?)
                } else if class == 2 {
                    Some(Value::Scalar(Some(i.imm as i64 as u64)))
                } else {
                    None
                };
                map_access(pc, map, offset, width, class != 1, profile)?;
                if value.is_some_and(|v| v.scalar().is_none()) {
                    return Err(if profile.privileged {
                        unsupported(pc, "privileged pointer store to map")
                    } else {
                        reject(pc, "pointer store to map")
                    });
                }
                if class == 1 {
                    // Shared values can change between instructions, including
                    // accesses through aliases. Every mutable read is fresh.
                    state.regs[i.dst] = if map.flags & (1 << 7) == 0
                        || map.frozen == Some(false)
                    {
                        Value::Scalar(None)
                    } else if map.frozen == Some(true) {
                        let bytes = map
                            .contents
                            .as_ref()
                            .filter(|v| v.len() == map.value_size as usize)
                            .ok_or_else(|| {
                                unsupported(pc, "frozen map value bytes")
                            })?;
                        let mut value = bytes
                            [offset as usize..offset as usize + width]
                            .iter()
                            .enumerate()
                            .fold(0u64, |v, (index, &b)| {
                                v | ((b as u64) << (index * 8))
                            });
                        if i.code & 0xe0 == 0x80 {
                            value = match width {
                                1 => value as i8 as i64 as u64,
                                2 => value as i16 as i64 as u64,
                                _ => value as i32 as i64 as u64,
                            };
                        }
                        Value::Scalar(Some(value))
                    } else {
                        return Err(unsupported(pc, "map freeze state"));
                    };
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if matches!(base, Value::Map(_)) {
                return Err(unsupported(pc, "map object BTF access"));
            }
            if matches!(
                base,
                Value::Context(_) | Value::Packet { .. } | Value::PacketEnd
            ) {
                let value = if class == 3 {
                    Some(read(i.src)?)
                } else if class == 2 {
                    Some(Value::Scalar(Some(i.imm as i64 as u64)))
                } else {
                    None
                };
                let loaded = context_access(
                    &state,
                    base,
                    i,
                    width,
                    value,
                    profile,
                    attach_type,
                )?;
                if class == 1 {
                    state.regs[i.dst] = loaded;
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            let (frame_index, offset) = match base {
                Value::Stack { frame, offset } => (
                    frame,
                    offset
                        .checked_add(i.off as i64)
                        .ok_or_else(|| reject(pc, "stack offset overflow"))?,
                ),
                Value::Context(_) => {
                    return Err(unsupported(
                        pc,
                        "program-specific context access",
                    ));
                }
                Value::Scalar(_) => {
                    return Err(reject(pc, "scalar memory address"));
                }
                _ => return Err(reject(pc, "memory base register")),
            };
            if offset < -512 || offset > -(width as i64) {
                return Err(reject(pc, "stack access bounds"));
            }
            let start = (512 + offset) as usize;
            let end = start + width;
            if profile.flags & 1 != 0 && start % width != 0 {
                return Err(reject(pc, "strict memory alignment"));
            }
            let current_frame = state.frames.len() - 1;
            let frame = state
                .frames
                .get_mut(frame_index)
                .ok_or_else(|| reject(pc, "expired stack frame"))?;
            stack_depths[frame.function] =
                stack_depths[frame.function].max((-offset) as usize);
            if class == 1 {
                if !profile.privileged && frame.stack[start..end].contains(&257)
                {
                    return Err(reject(pc, "uninitialized stack"));
                }
                if width == 8 && frame.spills.contains_key(&start) {
                    state.regs[i.dst] = frame.spills[&start];
                } else {
                    if frame.spills.iter().any(|(&p, v)| {
                        p < end && p + 8 > start && v.scalar().is_none()
                    }) {
                        return Err(reject(pc, "partial pointer spill read"));
                    }
                    let known = frame.stack[start..end]
                        .iter()
                        .all(|&b| b < 256)
                        .then(|| {
                            frame.stack[start..end]
                                .iter()
                                .enumerate()
                                .fold(0u64, |v, (n, &b)| {
                                    v | ((b as u64) << (n * 8))
                                })
                        });
                    let signed = i.code & 0xe0 == 0x80;
                    state.regs[i.dst] = Value::Scalar(known.map(|v| {
                        if signed {
                            match width {
                                1 => v as i8 as i64 as u64,
                                2 => v as i16 as i64 as u64,
                                _ => v as i32 as i64 as u64,
                            }
                        } else {
                            v
                        }
                    }));
                }
            } else {
                let value = if class == 3 {
                    read(i.src)?
                } else {
                    Value::Scalar(Some(i.imm as i64 as u64))
                };
                if frame_index != current_frame
                    && matches!(value, Value::Stack { .. })
                {
                    return Err(reject(
                        pc,
                        "stack pointer spill into caller frame",
                    ));
                }
                if value.scalar().is_none() && (width != 8 || start % 8 != 0) {
                    return Err(unsupported(
                        pc,
                        "partial or unaligned pointer store",
                    ));
                }
                if !profile.privileged
                    && frame.spills.iter().any(|(&p, v)| {
                        p < end && p + 8 > start && v.scalar().is_none()
                    })
                    && width != 8
                {
                    return Err(reject(pc, "partial pointer spill overwrite"));
                }
                frame.spills.retain(|&p, _| p >= end || p + 8 <= start);
                for index in 0..width {
                    frame.stack[start + index] = match value {
                        Value::Scalar(Some(v)) => {
                            ((v >> (index * 8)) & 255) as u16
                        }
                        _ => 256,
                    };
                }
                if width == 8 {
                    frame.spills.insert(start, value);
                }
            }
        } else if i.code == 0x95 {
            if state.frames.len() > 1 {
                if matches!(state.regs[0], Value::Stack { .. }) {
                    return Err(reject(pc, "stack pointer returned to caller"));
                }
                let callee = state.frames.pop().unwrap();
                state.regs[1..6].fill(Value::Unset);
                state.regs[6..10].copy_from_slice(&callee.saved);
                state.regs[10] = Value::Stack {
                    frame: state.frames.len() - 1,
                    offset: 0,
                };
                next = callee.return_pc;
            } else {
                match read(0)? {
                    Value::Scalar(value) => {
                        let range = match (profile.program_type, attach_type) {
                            (8, 1) | (18, 8 | 9) => Some((0, 3)),
                            (18, 19 | 20 | 29..=32 | 51..=53) => Some((1, 1)),
                            (8 | 9 | 18, _) => Some((0, 1)),
                            _ => None,
                        };
                        if let Some((min, max)) = range {
                            match value {
                                Some(v) if (min..=max).contains(&v) => {}
                                Some(_) => {
                                    return Err(reject(
                                        pc,
                                        "program return range",
                                    ));
                                }
                                None => {
                                    return Err(unsupported(
                                        pc,
                                        "program return interval",
                                    ));
                                }
                            }
                        }
                    }
                    _ if profile.privileged => {
                        return Err(unsupported(
                            pc,
                            "privileged pointer return",
                        ));
                    }
                    _ => return Err(reject(pc, "pointer return")),
                }
                completed += 1;
                continue;
            }
        } else if (class == 5 || class == 6) && op != 0x80 {
            let destination = target(
                pc,
                if i.code == 0x06 {
                    i.imm as i64
                } else {
                    i.off as i64
                },
                n,
            )?;
            if op == 0 {
                next = destination;
            } else {
                let a = read(i.dst)?;
                let b = if reg {
                    read(i.src)?
                } else {
                    Value::Scalar(Some(i.imm as i64 as u64))
                };
                let condition = match (a, b) {
                    (Value::Scalar(Some(a)), Value::Scalar(Some(b))) => {
                        Some(compare(a, b, i))
                    }
                    (Value::Scalar(_), Value::Scalar(_))
                        if reg && i.dst == i.src && op != 0x40 =>
                    {
                        Some(compare(0, 0, i))
                    }
                    (Value::Scalar(_), Value::Scalar(_)) => None,
                    _ => {
                        let mut branch = state.clone();
                        if !packet_comparison(&mut state, &mut branch, a, b, i)
                        {
                            return Err(unsupported(pc, "pointer comparison"));
                        }
                        branch.pc = destination;
                        pending.push((branch, parent));
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                };
                if condition != Some(false) {
                    let mut branch = state.clone();
                    branch.pc = destination;
                    pending.push((branch, parent));
                }
                if condition == Some(true) {
                    continue;
                }
            }
        } else if i.code == 0x85 {
            if i.src != 1 {
                return Err(unsupported(pc, "kernel helper or kfunc effect"));
            }
            if state.frames.len() >= 8 {
                return Err(reject(pc, "call frame limit"));
            }
            let destination = target(pc, i.imm as i64, n)?;
            let arguments: [Value; 5] = state.regs[1..6].try_into().unwrap();
            let saved = state.regs[6..10].try_into().unwrap();
            let frame_index = state.frames.len();
            state.frames.push(Frame::new(
                function_at(destination),
                next,
                saved,
            ));
            state.regs = [Value::Unset; 11];
            state.regs[1..6].copy_from_slice(&arguments);
            state.regs[10] = Value::Stack {
                frame: frame_index,
                offset: 0,
            };
            next = destination;
        } else if class == 3 {
            atomic(&mut state, i, profile, &mut stack_depths, maps)?;
        } else {
            return Err(unsupported(pc, "packet access"));
        }
        state.pc = next;
        pending.push((state, parent));
    }
    if completed == 0 {
        return Err(reject(0, "program exit"));
    }
    let mut combined = vec![0usize; starts.len()];
    for &function in &order {
        let own = match stack_mode {
            StackMode::Jit => stack_depths[function].div_ceil(16) * 16,
            StackMode::Interpreter => {
                stack_depths[function].max(1).div_ceil(32) * 32
            }
        };
        let callees = calls[function]
            .iter()
            .map(|&callee| combined[callee])
            .max()
            .unwrap_or(0);
        combined[function] = own + callees;
        if combined[function] > 512 {
            return Err(reject(starts[function], "combined call stack limit"));
        }
    }
    Ok(steps)
}

fn context_access(
    state: &State,
    base: Value,
    i: Instruction,
    width: usize,
    stored: Option<Value>,
    profile: Profile,
    attach_type: u32,
) -> Result<Value, Decision> {
    let pc = state.pc;
    let write = stored.is_some();
    if let Value::Packet { metadata, offset } = base {
        if write && profile.program_type == 8 {
            return Err(reject(pc, "cgroup packet write policy"));
        }
        let offset = offset
            .checked_add(i.off as i64)
            .ok_or_else(|| reject(pc, "packet offset overflow"))?;
        let bound = state.packet_ranges[metadata as usize] as i64;
        if offset < 0 || offset > bound - width as i64 {
            return Err(reject(pc, "packet access beyond established range"));
        }
        if profile.flags & 1 != 0 && (offset + 2) % width as i64 != 0 {
            return Err(reject(pc, "strict packet alignment"));
        }
        if let Some(value) = stored {
            if value.scalar().is_none() {
                return Err(if profile.privileged {
                    unsupported(pc, "privileged pointer store into packet")
                } else {
                    reject(pc, "pointer leakage into packet")
                });
            }
        }
        return Ok(Value::Scalar(None));
    }
    if base == Value::PacketEnd {
        return Err(reject(pc, "packet end used as memory address"));
    }
    if base != Value::Context(0) {
        return Err(reject(pc, "modified context pointer access"));
    }
    if !profile.privileged && stored.is_some_and(|v| v.scalar().is_none()) {
        return Err(reject(pc, "pointer leakage into context"));
    }
    let offset = i.off as i64;
    if offset < 0 || offset % width as i64 != 0 {
        return Err(reject(pc, "context offset or alignment"));
    }
    let offset = offset as usize;
    let signed = i.code & 0xe0 == 0x80;
    if profile.program_type == 9 {
        if offset >= 80 || (50..52).contains(&offset) {
            return Err(reject(pc, "socket field bounds"));
        }
        let narrow = matches!(offset, 4 | 8 | 12 | 44 | 72 | 76)
            || (24..44).contains(&offset)
            || (52..72).contains(&offset);
        let width_allowed = if (48..50).contains(&offset) {
            width <= 2 || (offset == 48 && width == 4)
        } else if narrow {
            width <= 4
        } else {
            width == 4
        };
        if !width_allowed {
            return Err(reject(pc, "socket field width"));
        }
        let allowed = match offset {
            0 | 16 | 20 => matches!(attach_type, 2 | 34),
            24..=27 => attach_type == 12 && !write,
            28..=43 => attach_type == 13 && !write,
            44..=47 => matches!(attach_type, 12 | 13) && !write,
            _ => !write,
        };
        if !allowed {
            return Err(reject(pc, "socket attachment access policy"));
        }
        return Ok(Value::Scalar(None));
    }
    if profile.program_type == 18 {
        let family_allowed = match offset {
            4..=7 => matches!(attach_type, 8 | 10 | 14 | 19 | 29 | 31),
            8..=23 => matches!(attach_type, 9 | 11 | 15 | 20 | 30 | 32),
            40..=43 => attach_type == 14,
            44..=59 => attach_type == 15,
            _ => true,
        };
        if !family_allowed {
            return Err(reject(pc, "socket address attachment family"));
        }
        match offset {
            4..=27 | 40..=59 => {
                let wide = width == 8
                    && ((8..24).contains(&offset) && offset + width <= 24
                        || (44..60).contains(&offset) && offset + width <= 60);
                if !wide && (width > 4 || write && width != 4) {
                    return Err(reject(pc, "socket address field width"));
                }
            }
            0..=3 | 28..=39 if !write && width == 4 => {}
            64 if !write && width == 8 => {
                return Err(unsupported(pc, "socket address socket pointer"));
            }
            _ => return Err(reject(pc, "socket address field access")),
        }
        return Ok(Value::Scalar(None));
    }
    if profile.program_type == 6 {
        if offset >= 24 || width != 4 {
            return Err(reject(pc, "XDP context field width or bounds"));
        }
        if offset == 20 || (write && offset == 16) {
            return Err(unsupported(pc, "XDP attachment or offload policy"));
        }
        if write || (signed && offset < 12) {
            return Err(reject(pc, "XDP context access policy"));
        }
        return Ok(match offset {
            0 => Value::Packet {
                metadata: false,
                offset: 0,
            },
            4 => Value::PacketEnd,
            8 => Value::Packet {
                metadata: true,
                offset: 0,
            },
            _ => Value::Scalar(None),
        });
    }
    if offset >= 192
        || (144..152).contains(&offset)
        || (181..184).contains(&offset)
    {
        return Err(reject(pc, "skb context field bounds"));
    }
    let control = (48..68).contains(&offset);
    if profile.program_type == 1 {
        if (72..84).contains(&offset)
            || (88..140).contains(&offset)
            || (140..144).contains(&offset)
            || (152..164).contains(&offset)
            || offset == 180
            || offset >= 184
            || (write && !control)
        {
            return Err(reject(pc, "socket context access policy"));
        }
    } else if profile.program_type == 8 {
        if (72..76).contains(&offset)
            || (140..144).contains(&offset)
            || (160..164).contains(&offset)
            || (76..84).contains(&offset) && !profile.bpf_capable
            || write
                && !(control
                    || matches!(offset, 8 | 32)
                    || offset == 152 && profile.bpf_capable)
        {
            return Err(reject(pc, "cgroup skb context access policy"));
        }
    } else if profile.program_type == 14 {
        if (8..12).contains(&offset)
            || (72..76).contains(&offset)
            || (140..144).contains(&offset)
            || (152..164).contains(&offset)
            || (184..192).contains(&offset)
            || write && !matches!(offset, 32 | 44)
        {
            return Err(reject(pc, "stream skb context access policy"));
        }
    } else if (88..140).contains(&offset)
        || write && !control && ![8, 12, 32, 44, 72, 152].contains(&offset)
    {
        return Err(reject(pc, "traffic-control context access policy"));
    }
    if control {
        if offset + width > 68 {
            return Err(reject(pc, "skb control buffer bounds"));
        }
    } else if (76..84).contains(&offset) || (140..144).contains(&offset) {
        if width != 4 || signed {
            return Err(reject(pc, "packet pointer context field width"));
        }
        return Ok(match offset {
            76 => Value::Packet {
                metadata: false,
                offset: 0,
            },
            80 => Value::PacketEnd,
            _ => Value::Packet {
                metadata: true,
                offset: 0,
            },
        });
    } else if (92..132).contains(&offset) {
        if width != 4 {
            return Err(reject(pc, "skb address field width"));
        }
    } else if (152..160).contains(&offset)
        || (168..176).contains(&offset)
        || (184..192).contains(&offset)
    {
        if width != 8 || (write && offset != 152) {
            return Err(reject(pc, "wide skb context field access"));
        }
        if offset == 168 {
            return Err(unsupported(pc, "nullable socket context pointer"));
        }
    } else if offset == 180 {
        if !matches!(profile.program_type, 3 | 4) || width != 1 {
            return Err(reject(pc, "timestamp type field width"));
        }
    } else if width > 4 || (write && width != 4) {
        return Err(reject(pc, "scalar skb context field width"));
    }
    Ok(Value::Scalar(None))
}

fn packet_comparison(
    fallthrough: &mut State,
    taken: &mut State,
    a: Value,
    b: Value,
    i: Instruction,
) -> bool {
    if i.code & 7 != 5 || i.code & 8 == 0 {
        return false;
    }
    let pair = |pointer, end| match (pointer, end) {
        (
            Value::Packet {
                metadata: false,
                offset,
            },
            Value::PacketEnd,
        ) => Some((false, offset)),
        (
            Value::Packet {
                metadata: true,
                offset,
            },
            Value::Packet {
                metadata: false,
                offset: 0,
            },
        ) => Some((true, offset)),
        _ => None,
    };
    let (metadata, offset, reversed) =
        if let Some((metadata, offset)) = pair(a, b) {
            (metadata, offset, false)
        } else if let Some((metadata, offset)) = pair(b, a) {
            (metadata, offset, true)
        } else {
            return false;
        };
    let (longer_taken, strict) = match (i.code & 0xf0, reversed) {
        (0x20, false) | (0xa0, true) => (false, false),
        (0x30, false) | (0xb0, true) => (false, true),
        (0xa0, false) | (0x20, true) => (true, true),
        (0xb0, false) | (0x30, true) => (true, false),
        _ => return false,
    };
    if (0..=65535).contains(&offset) {
        let (longer, shorter) = if longer_taken {
            (taken, fallthrough)
        } else {
            (fallthrough, taken)
        };
        let bound = offset as u32 + u32::from(strict);
        longer.packet_ranges[metadata as usize] =
            longer.packet_ranges[metadata as usize].max(bound);
        shorter.packet_limits[metadata as usize] =
            shorter.packet_limits[metadata as usize].min(bound as i64 - 1);
    }
    true
}

fn call_order(
    calls: &[Vec<usize>],
    starts: &[usize],
) -> Result<Vec<usize>, Decision> {
    let mut color = vec![0u8; calls.len()];
    let mut order = Vec::with_capacity(calls.len());
    for root in 0..calls.len() {
        if color[root] != 0 {
            continue;
        }
        let mut walk = vec![(root, 0)];
        color[root] = 1;
        while let Some(&(function, cursor)) = walk.last() {
            if cursor == calls[function].len() {
                color[function] = 2;
                order.push(function);
                walk.pop();
                continue;
            }
            walk.last_mut().unwrap().1 += 1;
            let callee = calls[function][cursor];
            if color[callee] == 1 {
                return Err(reject(starts[callee], "recursive local call"));
            }
            if color[callee] == 0 {
                color[callee] = 1;
                walk.push((callee, 0));
            }
        }
    }
    Ok(order)
}

fn map_access(
    pc: usize,
    map: &MapInfo,
    offset: i64,
    width: usize,
    write: bool,
    profile: Profile,
) -> Result<(), Decision> {
    let forbidden = if write { 1 << 7 } else { 1 << 8 };
    if map.flags & forbidden != 0 {
        return Err(reject(pc, "map access permission"));
    }
    if offset < 0 || offset as u64 + width as u64 > map.value_size as u64 {
        return Err(reject(pc, "map value access bounds"));
    }
    if profile.flags & 1 != 0 && offset as usize % width != 0 {
        return Err(reject(pc, "strict map memory alignment"));
    }
    if map.btf_value_type_id != 0 {
        return Err(unsupported(pc, "map BTF field semantics"));
    }
    Ok(())
}

fn atomic(
    state: &mut State,
    i: Instruction,
    profile: Profile,
    stack_depths: &mut [usize],
    maps: Option<&[MapInfo]>,
) -> Result<(), Decision> {
    let pc = state.pc;
    if i.imm >= 0x100 {
        return Err(unsupported(pc, "acquire or release memory operation"));
    }
    let read = |r: usize| {
        if state.regs[r] == Value::Unset {
            Err(reject(pc, "uninitialized register"))
        } else {
            Ok(state.regs[r])
        }
    };
    let source = read(i.src)?;
    let base = read(i.dst)?;
    let expected = if i.imm == 0xf1 { Some(read(0)?) } else { None };
    if !profile.privileged
        && (source.scalar().is_none()
            || expected.is_some_and(|v| v.scalar().is_none()))
    {
        return Err(reject(pc, "atomic pointer leakage"));
    }
    if let Value::MapValue { map, offset } = base {
        let offset = offset
            .checked_add(i.off as i64)
            .ok_or_else(|| reject(pc, "map offset overflow"))?;
        let width = if i.code & 0x18 == 0 { 4 } else { 8 };
        let map = &maps.unwrap()[map];
        map_access(pc, map, offset, width, false, profile)?;
        map_access(pc, map, offset, width, true, profile)?;
        if offset % width as i64 != 0 {
            return Err(reject(pc, "atomic map alignment"));
        }
        if source.scalar().is_none()
            || expected.is_some_and(|v| v.scalar().is_none())
        {
            return Err(unsupported(
                pc,
                "privileged atomic map pointer operand",
            ));
        }
        if i.imm & 1 != 0 {
            state.regs[if i.imm == 0xf1 { 0 } else { i.src }] =
                Value::Scalar(None);
        }
        return Ok(());
    }
    let (frame_index, offset) = match base {
        Value::Stack { frame, offset } => (
            frame,
            offset
                .checked_add(i.off as i64)
                .ok_or_else(|| reject(pc, "stack offset overflow"))?,
        ),
        Value::Context(_) => return Err(reject(pc, "atomic context access")),
        Value::Map(_) | Value::MapValue { .. } => {
            return Err(unsupported(pc, "atomic map access"));
        }
        _ => return Err(reject(pc, "scalar memory address")),
    };
    let width = if i.code & 0x18 == 0 { 4 } else { 8 };
    if offset < -512 || offset > -(width as i64) {
        return Err(reject(pc, "stack access bounds"));
    }
    let start = (512 + offset) as usize;
    let end = start + width;
    if start % width != 0 {
        return Err(reject(pc, "atomic memory alignment"));
    }
    let frame = state
        .frames
        .get_mut(frame_index)
        .ok_or_else(|| reject(pc, "expired stack frame"))?;
    stack_depths[frame.function] =
        stack_depths[frame.function].max((-offset) as usize);
    if !profile.privileged && frame.stack[start..end].contains(&257) {
        return Err(reject(pc, "uninitialized stack"));
    }
    if frame
        .spills
        .iter()
        .any(|(&p, v)| p < end && p + 8 > start && v.scalar().is_none())
    {
        if width != 8 {
            return Err(reject(pc, "partial pointer spill read"));
        }
        return Err(unsupported(pc, "atomic pointer spill transformation"));
    }
    let Some(source) = source.scalar() else {
        return Err(unsupported(pc, "privileged atomic pointer operand"));
    };
    let expected = match expected {
        Some(v) => Some(v.scalar().ok_or_else(|| {
            unsupported(pc, "privileged atomic pointer comparison")
        })?),
        None => None,
    };
    let old = frame.stack[start..end].iter().all(|&b| b < 256).then(|| {
        frame.stack[start..end]
            .iter()
            .enumerate()
            .fold(0u64, |v, (n, &b)| v | ((b as u64) << (n * 8)))
    });
    let truncate = |value: u64| {
        if width == 4 {
            value as u32 as u64
        } else {
            value
        }
    };
    let source = source.map(truncate);
    let updated = match i.imm {
        0xe1 => source,
        0xf1 => match (old, expected.unwrap().map(truncate)) {
            (Some(a), Some(b)) if a == b => source,
            (Some(a), Some(b)) if a != b => Some(a),
            _ if old == source => old,
            _ => None,
        },
        operation => match (old, source) {
            (Some(a), Some(b)) => Some(truncate(match operation & !1 {
                0 => a.wrapping_add(b),
                0x40 => a | b,
                0x50 => a & b,
                0xa0 => a ^ b,
                _ => unreachable!(),
            })),
            _ if operation & !1 == 0x50 && source == Some(0) => Some(0),
            _ => None,
        },
    };
    frame.spills.retain(|&p, _| p >= end || p + 8 <= start);
    for index in 0..width {
        frame.stack[start + index] =
            updated.map_or(256, |v| ((v >> (index * 8)) & 255) as u16);
    }
    if i.imm & 1 != 0 {
        state.regs[if i.imm == 0xf1 { 0 } else { i.src }] = Value::Scalar(old);
    }
    Ok(())
}

fn arithmetic(a: u64, b: u64, i: Instruction) -> u64 {
    let wide = i.code & 7 == 7;
    let bits = if wide { 64 } else { 32 };
    let op = i.code & 0xf0;
    let a = if wide || (op == 0xd0 && i.imm == 64) {
        a
    } else {
        a as u32 as u64
    };
    let b = if wide { b } else { b as u32 as u64 };
    let v = match op {
        0 => a.wrapping_add(b),
        0x10 => a.wrapping_sub(b),
        0x20 => a.wrapping_mul(b),
        0x30 if b == 0 => 0,
        0x30 if i.off == 1 => {
            if wide {
                (a as i64).wrapping_div(b as i64) as u64
            } else {
                (a as i32).wrapping_div(b as i32) as u32 as u64
            }
        }
        0x30 => a / b,
        0x40 => a | b,
        0x50 => a & b,
        0x60 => a.wrapping_shl((b % bits) as u32),
        0x70 => a.wrapping_shr((b % bits) as u32),
        0x80 => a.wrapping_neg(),
        0x90 if b == 0 => a,
        0x90 if i.off == 1 => {
            if wide {
                (a as i64).wrapping_rem(b as i64) as u64
            } else {
                (a as i32).wrapping_rem(b as i32) as u32 as u64
            }
        }
        0x90 => a % b,
        0xa0 => a ^ b,
        0xc0 => {
            if wide {
                ((a as i64) >> ((b % bits) as u32)) as u64
            } else {
                ((a as i32) >> ((b % bits) as u32)) as u32 as u64
            }
        }
        0xd0 => {
            let swap = wide || i.code & 8 != 0;
            match i.imm {
                16 => {
                    if swap {
                        (a as u16).swap_bytes() as u64
                    } else {
                        a as u16 as u64
                    }
                }
                32 => {
                    if swap {
                        (a as u32).swap_bytes() as u64
                    } else {
                        a as u32 as u64
                    }
                }
                _ => {
                    if swap {
                        a.swap_bytes()
                    } else {
                        a
                    }
                }
            }
        }
        _ => a,
    };
    if wide || op == 0xd0 {
        v
    } else {
        v as u32 as u64
    }
}
fn compare(a: u64, b: u64, i: Instruction) -> bool {
    let wide = i.code & 7 == 5;
    let a = if wide { a } else { a as u32 as u64 };
    let b = if wide { b } else { b as u32 as u64 };
    let sa = if wide { a as i64 } else { a as i32 as i64 };
    let sb = if wide { b as i64 } else { b as i32 as i64 };
    match i.code & 0xf0 {
        0x10 => a == b,
        0x20 => a > b,
        0x30 => a >= b,
        0x40 => a & b != 0,
        0x50 => a != b,
        0x60 => sa > sb,
        0x70 => sa >= sb,
        0xa0 => a < b,
        0xb0 => a <= b,
        0xc0 => sa < sb,
        0xd0 => sa <= sb,
        _ => false,
    }
}
