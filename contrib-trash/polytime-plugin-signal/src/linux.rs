// SPDX-License-Identifier: GPL-2.0-or-later
//! Independent admission of Linux instruction images and explicit policy gaps.
//!
//! The caller supplies the program kind, flags, loading privilege, and expected
//! attachment type and loaded map descriptors. An
//! unsupported effect retains its own outcome, separate from a demonstrated
//! instruction violation. This analysis stands apart from the kernel's
//! decision. BTF field semantics, helper effects, and additional context
//! policies retain an explicit coverage outcome. `Accepted` describes the
//! implemented policy and instruction semantics; whole-kernel compatibility has
//! its own input scope.

use ::wasm_direct_core::primitive::{
    ShortPrimitive, SplitPrimitive, U64Primitive,
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::mem;
use wasm_direct_core::digest::{Context, SHA256};
mod scalar;
use scalar::Number;
mod ring;
use ring::Allocation;
mod btf;
mod cache;
mod callback;
mod dynptr;
pub use btf::{
    GraphTarget, MapField, ObjectLayout, Opaque, ProgramBtf, map_fields,
};
mod kernel_types;
pub use kernel_types::{Displayed, KernelType, KernelTypes, TypeError};
mod kfunc;
pub use kfunc::{
    KernelAttachment, KernelContextArgument, KernelEnvironment, KernelFunction,
    ProgramAttachment,
};
mod irq;
mod iterator;
mod memory;
mod object;
mod tracing;

#[derive(Copy, Clone, Debug)]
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

#[derive(Copy, Clone, Debug)]
pub enum StackMode {
    Jit,
    JitPrivate { minimum: usize },
    Interpreter,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ContextAbi {
    X86_64,
}

#[derive(Copy, Clone, Debug, Default)]
pub struct HelperAccess {
    pub gpl_compatible: Option<bool>,
    /// CAP_NET_ADMIN or CAP_SYS_ADMIN in the loading task or delegated token.
    pub net_capable: Option<bool>,
    /// Availability of kernel reads under the loading kernel's security
    /// policy.
    pub kernel_read: Option<bool>,
    pub user_read: Option<bool>,
    pub user_write: Option<bool>,
    pub syncookies: Option<bool>,
    pub timers: Option<bool>,
    pub jit_exceptions: Option<bool>,
    pub attachment_prototype: Option<u64>,
    pub cpu_ids: Option<u32>,
    pub operator_write_extent: Option<u32>,
    pub operator_private_stack: Option<bool>,
}

/// The program inputs a helper call reads: the loading profile, the helper
/// access, the live map descriptors, the program BTF and the loading kernel.
#[derive(Copy, Clone, Debug)]
struct Inputs<'a> {
    profile: Profile,
    access: HelperAccess,
    maps: &'a [MapInfo],
    btf: Option<ProgramBtf<'a>>,
    kernel: Option<&'a KernelEnvironment<'a>>,
}

#[derive(Copy, Clone, Debug)]
pub enum MapPrograms {
    Unbound,
    Bound {
        program_type: u32,
        jited: bool,
        xdp_has_frags: bool,
        sleepable: bool,
        expected_attach_type: u32,
        storage_cookies: [u64; 2],
        attachment_prototype: u64,
    },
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
    pub inner_map: Option<usize>,
    pub map_type: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub flags: u32,
    pub btf_value_type_id: u32,
    pub btf: Option<Vec<u8>>,
    pub kernel_types: Option<Arc<KernelTypes>>,
    pub ifindex: u32,
    pub extra: u64,
    pub arena_bounds: Option<(u64, u64)>,
    pub exclusive_program: bool,
    pub exclusive_key: Option<[u8; 32]>,
    /// The loader supplies the map's observed freeze state. An unknown state
    /// keeps read-only program access outside the implemented policy.
    pub frozen: Option<bool>,
    pub bypass_spec_v1: Option<bool>,
    pub programs: Option<MapPrograms>,
    pub storage_cookie: Option<u64>,
    /// Frozen array bytes, or little-endian instruction ordinals for an
    /// instruction array, held stable by the map owner.
    pub contents: Option<Vec<u8>>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Disposition {
    Accepted,
    Rejected,
    Unsupported,
    Resource,
}

#[derive(Clone, Debug)]
pub struct Decision {
    pub disposition: Disposition,
    pub instruction: usize,
    pub reason: &'static str,
    pub states: usize,
    /// Call sites whose flags remain zero and whose callback stays identical
    /// across every abstract path, as required by Linux loop lowering.
    pub inline_loops: Vec<usize>,
    pub kernel_loads: Vec<usize>,
    pub arena_accesses: Vec<usize>,
    pub tracepoint_context_loads: Vec<usize>,
    pub context_reads: Vec<(i64, u32)>,
    /// Instruction words outside every reachable abstract path. Wide
    /// immediates retain both words whenever their instruction is reachable.
    pub dead_instructions: Vec<usize>,
    pub socket_loads: Vec<(usize, bool)>,
    pub required_tracepoint_buffer: u32,
    pub required_iterator_buffers: [u32; 2],
    pub required_syscall_context: u32,
    executable: Option<Vec<u8>>,
}

impl Decision {
    /// The admitted input with unreachable words replaced by self-jumps.
    /// Instruction ordinals stay stable for relocations and access metadata.
    /// The native engine applies its ordinary structural checks to this image;
    /// a self-jump consumes invocation fuel if it is ever reached.
    pub fn executable(&self) -> Option<&[u8]> {
        self.executable.as_deref()
    }
}

/// What the loader hands to admission beside the image. An absent map table
/// makes every referenced map descriptor unsupported, and an absent ABI
/// keeps register-context programs outside the implemented policy.
#[derive(Copy, Clone, Debug)]
pub struct Loading<'a> {
    pub profile: Profile,
    pub stack_mode: StackMode,
    pub expected_attach_type: u32,
    pub maps: Option<&'a [MapInfo]>,
    pub abi: Option<ContextAbi>,
    pub access: HelperAccess,
    pub btf: Option<ProgramBtf<'a>>,
    pub kernel: Option<&'a KernelEnvironment<'a>>,
}

/// The accepted analysis: its state count, inline loop sites, kernel loads,
/// tracepoint context loads and the buffers the program requires.
type Admitted = (
    usize,
    Vec<usize>,
    Vec<usize>,
    Vec<usize>,
    Vec<usize>,
    u32,
    [u32; 2],
    u32,
    Vec<(usize, bool)>,
    Vec<(i64, u32)>,
    Vec<usize>,
);

#[derive(Copy, Clone, Debug)]
struct Instruction {
    code: u8,
    dst: usize,
    src: usize,
    off: i16,
    imm: i32,
}
impl Instruction {
    fn ordered_memory(self) -> Option<Self> {
        if self.code & 0xe7 != 0xc3 || !matches!(self.imm, 0x100 | 0x110) {
            return None;
        }
        Some(Self {
            code: (self.code & 0x18)
                | if self.imm == 0x100 { 0x61 } else { 0x63 },
            imm: 0,
            ..self
        })
    }

    fn read(b: &[u8; 8]) -> Self {
        Self {
            code: b[0],
            dst: (b[1] & 15).to_usize(),
            src: (b[1] >> 4).to_usize(),
            off: i16::from_le_bytes([b[2], b[3]]),
            imm: i32::from_le_bytes(b[4..8].try_into().unwrap()),
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Value {
    Unset,
    Scalar(Option<u64>),
    Bounded {
        number: Number,
        identity: usize,
        offset: Option<(i32, bool)>,
    },
    Context(i64),
    ContextRange {
        fixed: i64,
        offset: Number,
    },
    Function(usize),
    Stack {
        frame: usize,
        offset: i64,
    },
    StackRange {
        frame: usize,
        fixed: i64,
        offset: Number,
    },
    Packet {
        metadata: bool,
        offset: i64,
        range: i32,
    },
    PacketVariable {
        metadata: bool,
        offset: i64,
        range: i32,
        variable: Number,
        identity: usize,
    },
    PacketEnd,
    TraceBuffer {
        fixed: i64,
        offset: Number,
    },
    Buffer(memory::Buffer),
    PerCpu(KernelType),
    User(KernelType),
    Map(usize),
    InnerMap {
        map: usize,
        identity: usize,
    },
    Arena,
    MapElement {
        map: usize,
        offset: i64,
        identity: usize,
    },
    MapRange {
        map: usize,
        fixed: i64,
        offset: Number,
        identity: usize,
    },
    InstructionAddress {
        map: usize,
        offset: Number,
    },
    MapElementOrNull {
        map: usize,
        identity: usize,
    },
    Ring(Allocation),
    Dynptr(dynptr::Object),
    Memory(memory::Region),
    Kernel(KernelPointer),
    Socket {
        identity: usize,
        nullable: bool,
        common: bool,
        tcp: bool,
        xdp: bool,
        reference: Option<usize>,
        null_releases: bool,
    },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct KernelPointer {
    owner: KernelOwner,
    target: KernelType,
    offset: i64,
    variable: Number,
    nullable: bool,
    borrowed: bool,
    trusted: Option<bool>,
    untrusted: bool,
    rcu: bool,
    reference: Option<usize>,
    null_releases: bool,
    identity: usize,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum KernelOwner {
    Map(usize),
    Program,
}

impl KernelOwner {
    fn catalog<'a>(
        self,
        pc: usize,
        maps: &'a [MapInfo],
        kernel: Option<&'a KernelEnvironment<'_>>,
    ) -> Result<&'a Arc<KernelTypes>, Box<Decision>> {
        match self {
            Self::Map(index) => {
                maps.get(index).and_then(|map| map.kernel_types.as_ref())
            }
            Self::Program => kernel.map(|kernel| kernel.types),
        }
        .ok_or_else(|| unsupported(pc, "kernel BTF catalog"))
    }
}
impl Value {
    fn packet_address(self) -> Option<(bool, i64, i32, Number, usize)> {
        match self {
            Self::Packet {
                metadata,
                offset,
                range,
            } => Some((metadata, offset, range, Number::constant(0), 0)),
            Self::PacketVariable {
                metadata,
                offset,
                range,
                variable,
                identity,
            } => Some((metadata, offset, range, variable, identity)),
            _ => None,
        }
    }

    fn scalar(self) -> Option<Option<u64>> {
        match self {
            Self::Scalar(v) => Some(v),
            Self::Bounded { number, .. } => Some(number.exact()),
            _ => None,
        }
    }

    fn number(self) -> Option<Number> {
        match self {
            Self::Scalar(Some(v)) => Some(Number::constant(v)),
            Self::Scalar(None) => Some(Number::unknown()),
            Self::Bounded { number, .. } => Some(number),
            _ => None,
        }
    }

    fn numeric(number: Number, identity: usize) -> Self {
        match number.exact() {
            Some(value) => Self::Scalar(Some(value)),
            None => Self::Bounded {
                number,
                identity,
                offset: None,
            },
        }
    }

    fn map_address(self) -> Option<(usize, i64, Number)> {
        match self {
            Self::MapElement { map, offset, .. } => {
                Some((map, offset, Number::constant(0)))
            }
            Self::MapRange {
                map, fixed, offset, ..
            } => Some((map, fixed, offset)),
            _ => None,
        }
    }

    fn stack_address(self) -> Option<(usize, i64, Number)> {
        match self {
            Self::Stack { frame, offset } => {
                Some((frame, offset, Number::constant(0)))
            }
            Self::StackRange {
                frame,
                fixed,
                offset,
            } => Some((frame, fixed, offset)),
            _ => None,
        }
    }

    fn map_identity(self) -> Option<usize> {
        match self {
            Self::MapElement { identity, .. }
            | Self::MapRange { identity, .. }
            | Self::MapElementOrNull { identity, .. } => Some(identity),
            _ => None,
        }
    }

    fn map_handle(self) -> Option<(usize, Option<usize>)> {
        match self {
            Self::Map(map) => Some((map, None)),
            Self::InnerMap { map, identity } => Some((map, Some(identity))),
            _ => None,
        }
    }

    fn mapped(map: usize, fixed: i64, offset: Number, identity: usize) -> Self {
        match offset.exact() {
            Some(0) => Self::MapElement {
                map,
                offset: fixed,
                identity,
            },
            _ => Self::MapRange {
                map,
                fixed,
                offset,
                identity,
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct State {
    pc: usize,
    regs: [Value; 11],
    frames: Vec<Frame>,
    references: BTreeSet<usize>,
    context_references: BTreeMap<u32, usize>,
    object_layouts: BTreeMap<u32, Arc<btf::ObjectLayout>>,
    map_origins: BTreeMap<usize, usize>,
    modified_context: bool,
    may_goto_depth: usize,
    locks: Vec<irq::Lock>,
    irq: Vec<(usize, usize, bool)>,
    inherited_irq: bool,
    rcu_depth: usize,
    inherited_rcu: bool,
    preempt_depth: usize,
    inherited_preempt: bool,
    buffer_access: [u32; 2],
    syscall_access: u32,
}

impl State {
    fn map_owner(&self, value: Value) -> Option<usize> {
        value
            .map_identity()
            .and_then(|id| self.map_origins.get(&id).copied())
    }

    fn same_map(&self, pointer: Value, value: Value) -> bool {
        value.map_address().is_some_and(|(map, _, _)| {
            pointer.map_handle() == Some((map, self.map_owner(value)))
        })
    }

    fn irq_disabled(&self) -> bool {
        self.inherited_irq || !self.irq.is_empty()
    }

    fn rcu_active(&self, profile: Profile) -> bool {
        profile.flags & 16 == 0
            || self.rcu_depth != 0
            || self.inherited_rcu
            || !self.locks.is_empty()
    }

    fn explicit_rcu(&self) -> bool {
        self.rcu_depth != 0 || self.inherited_rcu
    }

    fn preempt_disabled(&self) -> bool {
        self.preempt_depth != 0 || self.inherited_preempt
    }

    fn expire_rcu(&mut self) {
        iterator::expire_rcu(self);
        visit_values(self, |value| {
            if let Value::Memory(region) = value
                && region.rcu
            {
                region.rcu = false;
                region.bounds.nullable = false;
                region.untrusted = true;
                region.read_only = true;
            }
            if let Value::Memory(region) = value
                && let Some(local) = &mut region.local_type
                && local.rcu
            {
                local.rcu = false;
                region.bounds.nullable = false;
                region.untrusted = true;
                region.read_only = true;
            }
            if let Value::Kernel(pointer) = value
                && pointer.rcu
            {
                pointer.rcu = false;
                pointer.nullable = false;
                pointer.trusted = Some(false);
                pointer.untrusted = true;
            }
        });
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Asynchronous {
    Timer,
    WorkQueue,
    TaskWork,
}

#[derive(Copy, Clone)]
struct AsyncCallback {
    entry: usize,
    map: usize,
    owner: Option<usize>,
    kind: Asynchronous,
}

impl AsyncCallback {
    fn state(
        self,
        caller: &State,
        info: &MapInfo,
        function: usize,
        identity: usize,
    ) -> State {
        let mut frame = Frame::new(function, 0, [Value::Unset; 4]);
        frame.asynchronous = Some(self.kind);
        frame.callback_entry = true;
        let mut callee = State {
            pc: self.entry,
            regs: [Value::Unset; 11],
            frames: vec![frame],
            references: BTreeSet::new(),
            context_references: BTreeMap::new(),
            object_layouts: caller.object_layouts.clone(),
            map_origins: self
                .owner
                .map(|owner| (identity, owner))
                .into_iter()
                .collect(),
            modified_context: false,
            may_goto_depth: 0,
            locks: Vec::new(),
            irq: Vec::new(),
            inherited_irq: false,
            rcu_depth: 0,
            inherited_rcu: false,
            preempt_depth: 0,
            inherited_preempt: false,
            buffer_access: [0; 2],
            syscall_access: 0,
        };
        callee.regs[1] =
            self.owner
                .map_or(Value::Map(self.map), |owner| Value::InnerMap {
                    map: self.map,
                    identity: owner,
                });
        callee.regs[2] = Value::Memory(memory::Region {
            bounds: Allocation {
                identity,
                nullable: false,
                size: info.key_size,
                fixed: 0,
                offset: Number::constant(0),
            },
            read_only: true,
            untrusted: false,
            rcu: false,
            fixed_only: false,
            reference: None,
            dynptr: None,
            local_type: None,
        });
        callee.regs[3] = Value::MapElement {
            map: self.map,
            offset: 0,
            identity,
        };
        callee.regs[10] = Value::Stack {
            frame: 0,
            offset: 0,
        };
        callee
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Frame {
    function: usize,
    return_pc: usize,
    saved: [Value; 4],
    // 0..255: constant byte; 256: initialized scalar; 257: uninitialized;
    // 258: IRQ state; 259: an owned iterator; 260: a dynamic pointer.
    stack: [u16; 512],
    spills: BTreeMap<usize, Value>,
    scalar_slots: BTreeMap<usize, (usize, Value)>,
    zero_bytes: [bool; 512],
    allocated_stack: usize,
    callback: Option<[Value; 5]>,
    callback_depth: u64,
    iterators: BTreeMap<usize, iterator::Cursor>,
    dynptrs: BTreeMap<usize, dynptr::Object>,
    asynchronous: Option<Asynchronous>,
    callback_entry: bool,
    tree_callback: bool,
}

impl Frame {
    fn new(function: usize, return_pc: usize, saved: [Value; 4]) -> Self {
        Self {
            function,
            return_pc,
            saved,
            stack: [257; 512],
            spills: BTreeMap::new(),
            scalar_slots: BTreeMap::new(),
            zero_bytes: [false; 512],
            allocated_stack: 0,
            callback: None,
            callback_depth: 0,
            iterators: BTreeMap::new(),
            dynptrs: BTreeMap::new(),
            asynchronous: None,
            callback_entry: false,
            tree_callback: false,
        }
    }
}

fn reject(pc: usize, reason: &'static str) -> Box<Decision> {
    Box::new(Decision {
        disposition: Disposition::Rejected,
        instruction: pc,
        reason,
        states: 0,
        inline_loops: Vec::new(),
        kernel_loads: Vec::new(),
        arena_accesses: Vec::new(),
        tracepoint_context_loads: Vec::new(),
        context_reads: Vec::new(),
        dead_instructions: Vec::new(),
        socket_loads: Vec::new(),
        required_tracepoint_buffer: 0,
        required_iterator_buffers: [0; 2],
        required_syscall_context: 0,
        executable: None,
    })
}
fn unsupported(pc: usize, reason: &'static str) -> Box<Decision> {
    Box::new(Decision {
        disposition: Disposition::Unsupported,
        instruction: pc,
        reason,
        states: 0,
        inline_loops: Vec::new(),
        kernel_loads: Vec::new(),
        arena_accesses: Vec::new(),
        tracepoint_context_loads: Vec::new(),
        context_reads: Vec::new(),
        dead_instructions: Vec::new(),
        socket_loads: Vec::new(),
        required_tracepoint_buffer: 0,
        required_iterator_buffers: [0; 2],
        required_syscall_context: 0,
        executable: None,
    })
}
fn target(pc: usize, delta: i64, n: usize) -> Result<usize, Box<Decision>> {
    let destination = pc.to_i64() + 1 + delta;
    if destination < 0 || destination >= n.to_i64() {
        Err(reject(pc, "branch outside instruction image"))
    } else {
        Ok(destination.to_usize())
    }
}

fn program_return(
    pc: usize,
    value: Value,
    profile: Profile,
    attach: u32,
    kernel: Option<&KernelEnvironment<'_>>,
) -> Result<(), Box<Decision>> {
    if matches!(profile.program_type, 26 | 27 | 29) {
        return tracing::returned(pc, value, profile, attach, kernel);
    }
    let range = match (profile.program_type, attach) {
        (2, 56 | 57) => Some((0, 1)),
        (8, 1) | (18, 8 | 9) => Some((0, 3)),
        (18, 19 | 20 | 29..=32 | 51..=53) => Some((1, 1)),
        (8 | 9 | 13 | 15 | 18 | 23 | 25 | 30 | 32, _) => Some((0, 1)),
        _ => None,
    };
    match value {
        Value::Unset => Err(reject(pc, "uninitialized program return")),
        value if value.scalar().is_some() => {
            if let Some((min, max)) = range {
                let number = value.number().unwrap();
                if number.lo < min || number.hi > max {
                    return Err(reject(pc, "program return range"));
                }
            }
            Ok(())
        }
        _ if profile.privileged && range.is_none() => Ok(()),
        _ => Err(reject(pc, "pointer return")),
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
    admit_loading(
        image,
        Loading {
            profile,
            stack_mode,
            expected_attach_type,
            maps: None,
            abi: None,
            access: HelperAccess::default(),
            btf: None,
            kernel: None,
        },
    )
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
    admit_loading(
        image,
        Loading {
            profile,
            stack_mode,
            expected_attach_type,
            maps: Some(maps),
            abi: None,
            access: HelperAccess::default(),
            btf: None,
            kernel: None,
        },
    )
}

/// Uses the loading kernel's register-context ABI, independently of the host
/// running this analysis. The caller supplies the target alongside live maps.
pub fn admit_with_maps_and_abi(
    image: &[u8],
    profile: Profile,
    stack_mode: StackMode,
    expected_attach_type: u32,
    maps: &[MapInfo],
    abi: ContextAbi,
) -> Decision {
    admit_loading(
        image,
        Loading {
            profile,
            stack_mode,
            expected_attach_type,
            maps: Some(maps),
            abi: Some(abi),
            access: HelperAccess::default(),
            btf: None,
            kernel: None,
        },
    )
}

pub fn admit_with_helper_access(
    image: &[u8],
    profile: Profile,
    stack_mode: StackMode,
    expected_attach_type: u32,
    maps: &[MapInfo],
    abi: ContextAbi,
    access: HelperAccess,
) -> Decision {
    admit_loading(
        image,
        Loading {
            profile,
            stack_mode,
            expected_attach_type,
            maps: Some(maps),
            abi: Some(abi),
            access,
            btf: None,
            kernel: None,
        },
    )
}

/// Classifies an image with every input the loader hands over.
pub fn admit_loading(image: &[u8], loading: Loading<'_>) -> Decision {
    match analyze(image, loading) {
        Ok((
            states,
            inline_loops,
            kernel_loads,
            arena_accesses,
            tracepoint_context_loads,
            required_tracepoint_buffer,
            required_iterator_buffers,
            required_syscall_context,
            socket_loads,
            context_reads,
            dead_instructions,
        )) => {
            let mut executable = image.to_vec();
            for &pc in &dead_instructions {
                executable[pc * 8..pc * 8 + 8]
                    .copy_from_slice(&[0x05, 0, 0xff, 0xff, 0, 0, 0, 0]);
            }
            Decision {
                disposition: Disposition::Accepted,
                instruction: 0,
                reason: "all reachable states admitted",
                states,
                inline_loops,
                kernel_loads,
                arena_accesses,
                tracepoint_context_loads,
                required_tracepoint_buffer,
                required_iterator_buffers,
                required_syscall_context,
                socket_loads,
                context_reads,
                dead_instructions,
                executable: Some(executable),
            }
        }
        Err(d) => *d,
    }
}

fn arithmetic_fields(i: Instruction, pc: usize) -> Result<(), Box<Decision>> {
    let class = i.code & 7;
    let op = i.code & 0xf0;
    let reg = i.code & 8 != 0;
    if i.dst == 10 {
        return Err(reject(pc, "write to frame pointer"));
    }
    if i.code == 0xbf && i.off == 1 && matches!(i.imm, 1 | 65536) {
        return Ok(());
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
                && (i.off == 0 || (i.off == 1 && [0x30, 0x90].contains(&op)))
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
    Ok(())
}

fn analyze(
    image: &[u8],
    loading: Loading<'_>,
) -> Result<Admitted, Box<Decision>> {
    let Loading {
        profile,
        stack_mode,
        expected_attach_type,
        maps,
        abi,
        access,
        btf,
        kernel,
    } = loading;
    let extension = if profile.program_type == 28 {
        Some(tracing::extension(
            profile,
            expected_attach_type,
            stack_mode,
            btf,
            kernel,
        )?)
    } else {
        None
    };
    let profile = extension.map_or(profile, |(program_type, _, _)| Profile {
        program_type,
        ..profile
    });
    let expected_attach_type =
        extension.map_or(expected_attach_type, |(_, attach, _)| attach);
    if image.is_empty() || !image.len().is_multiple_of(8) {
        return Err(reject(0, "instruction image length"));
    }
    if !profile.bpf_capable && !matches!(profile.program_type, 1 | 8) {
        return Err(reject(0, "program type requires BPF capability"));
    }
    let n = image.len() / 8;
    if n > 1_000_000 || (!profile.bpf_capable && n > 4096) {
        return Err(reject(0, "instruction count limit"));
    }
    let insns = image
        .as_chunks::<8>()
        .0
        .iter()
        .map(Instruction::read)
        .collect::<Vec<_>>();
    let map_descriptor = |pc: usize, instruction: &Instruction| {
        if matches!(instruction.src, 5 | 6) {
            kernel
                .and_then(|kernel| kernel.map_descriptors)
                .ok_or_else(|| {
                    unsupported(pc, "map descriptor array metadata")
                })?
                .iter()
                .find(|(index, _)| *index == instruction.imm)
                .map(|(_, descriptor)| *descriptor)
                .ok_or_else(|| reject(pc, "map descriptor array access"))
        } else {
            Ok(instruction.imm)
        }
    };
    let mut landing = vec![true; n];
    let mut function_entries = BTreeSet::from([0]);
    let mut metadata_operand = None;
    let mut pc = 0;
    while pc < n {
        let i = insns[pc];
        let class = i.code & 7;
        let op = i.code & 0xf0;
        let reg = i.code & 8 != 0;
        if kernel.is_none()
            && i.code == 0x85
            && i.src == 2
            && (i.imm != 0 || i.off != 0)
        {
            metadata_operand.get_or_insert(pc);
        }
        if i.code == 0x85 && i.src == 2 {
            if matches!(stack_mode, StackMode::Interpreter) {
                return Err(reject(pc, "kernel function requires JIT"));
            }
            match access.gpl_compatible {
                Some(true) => {}
                Some(false) => {
                    return Err(reject(pc, "kernel function license"));
                }
                None => return Err(unsupported(pc, "kernel function license")),
            }
        }
        if !profile.bpf_capable
            && ((i.code == 0x18 && i.src == 4)
                || (i.code == 0x85 && [1, 2].contains(&i.src)))
        {
            return Err(reject(pc, "function loading requires BPF capability"));
        }
        if (i.code == 0x85 && i.src == 1) || (i.code == 0x18 && i.src == 4) {
            function_entries.insert(target(pc, i64::from(i.imm), n)?);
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
                    if (reg && (i.code != 0x0d || i.off != 0 || i.imm != 0))
                        || (!reg && i.dst != 0)
                        || i.src != 0
                        || (class == 5 && i.imm != 0)
                        || (class == 6 && i.off != 0)
                    {
                        return Err(reject(pc, "jump reserved fields"));
                    }
                } else if op == 0xe0 {
                    if i.code != 0xe5 || i.src != 0 || i.dst != 0 || i.imm != 0
                    {
                        return Err(reject(
                            pc,
                            "conditional break reserved fields",
                        ));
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
            0 if [0x20, 0x28, 0x30, 0x40, 0x48, 0x50].contains(&i.code) => {
                if i.dst != 0
                    || i.off != 0
                    || (i.code & 0xe0 == 0x20 && i.src != 0)
                {
                    return Err(reject(pc, "packet load reserved fields"));
                }
            }
            _ => return Err(reject(pc, "unknown instruction")),
        }
        pc += 1;
    }
    if ![0x95, 0x05, 0x06, 0x0d].contains(&insns[n - 1].code) {
        return Err(reject(
            n - 1,
            "last instruction must terminate a control-flow block",
        ));
    }
    let exception_entry =
        btf.map(ProgramBtf::exception_entry).transpose()?.flatten();
    if let Some(entry) = exception_entry {
        if entry >= n || !landing[entry] {
            return Err(reject(entry, "exception callback entry"));
        }
        function_entries.insert(entry);
        if function_entries.len() > 256 {
            return Err(reject(entry, "function count limit"));
        }
    }
    let starts = function_entries.into_iter().collect::<Vec<_>>();
    let functions = btf
        .map(|btf| {
            btf.functions(
                &starts,
                profile.program_type,
                expected_attach_type,
                kernel,
            )
        })
        .transpose()?;
    let function_at = |pc| starts.partition_point(|&start| start <= pc) - 1;
    for (pc, instruction) in insns.iter().enumerate() {
        if landing[pc] && instruction.code == 0x85 && instruction.src == 1 {
            let destination = target(pc, i64::from(instruction.imm), n)?;
            if functions
                .as_ref()
                .and_then(|table| table.get(function_at(destination)))
                .is_some_and(|function| function.exception_callback)
            {
                return Err(reject(pc, "direct exception callback call"));
            }
        }
    }
    let mut instruction_tables = BTreeMap::new();
    for (pc, i) in insns.iter().enumerate() {
        if !landing[pc] || i.code != 0x18 || !matches!(i.src, 1 | 2 | 5 | 6) {
            continue;
        }
        let Some(maps) = maps else { continue };
        let descriptor = map_descriptor(pc, i)?;
        let Some((index, map)) = maps
            .iter()
            .enumerate()
            .find(|(_, map)| map.fd >= 0 && map.fd == descriptor)
        else {
            continue;
        };
        if map.map_type == 34 {
            let index = map.id.filter(|&id| id != 0).map_or(index, |id| {
                maps.iter().position(|map| map.id == Some(id)).unwrap()
            });
            instruction_tables
                .insert(index, instruction_table(pc, map, &landing)?);
        }
    }
    let mut indirect_edges = vec![Vec::new(); starts.len()];
    for (function, &start) in starts.iter().enumerate() {
        let end = starts.get(function + 1).copied().unwrap_or(n);
        if !insns[start..end].iter().any(|i| i.code == 0x0d) {
            continue;
        }
        for table in instruction_tables.values() {
            if table
                .iter()
                .min()
                .is_some_and(|&first| first >= start && first < end)
            {
                if table.iter().any(|&destination| {
                    destination < start || destination >= end
                }) {
                    return Err(reject(
                        start,
                        "instruction table crosses function boundary",
                    ));
                }
                indirect_edges[function].extend(table);
            }
        }
        indirect_edges[function].sort_unstable();
        indirect_edges[function].dedup();
        if indirect_edges[function].is_empty() {
            return Err(reject(
                start,
                "indirect jump requires an instruction table",
            ));
        }
    }
    let mut calls = vec![Vec::new(); starts.len()];
    for (function, &start) in starts.iter().enumerate() {
        if !landing[start] {
            return Err(reject(start, "function starts inside wide immediate"));
        }
        let end = starts.get(function + 1).copied().unwrap_or(n);
        if ![0x95, 0x05, 0x06, 0x0d].contains(&insns[end - 1].code) {
            return Err(reject(end - 1, "function fallthrough"));
        }
        for pc in start..end {
            if !landing[pc] {
                continue;
            }
            let i = insns[pc];
            if i.code == 0x85 && i.src == 1 {
                let callee = function_at(target(pc, i64::from(i.imm), n)?);
                if !calls[function].contains(&callee) {
                    calls[function].push(callee);
                }
            }
            if [5, 6].contains(&(i.code & 7))
                && ![0x80, 0x90].contains(&(i.code & 0xf0))
                && i.code != 0x0d
            {
                let delta = if i.code == 0x06 {
                    i64::from(i.imm)
                } else {
                    i64::from(i.off)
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
    let mut throwing = vec![false; starts.len()];
    let mut tail_calling = vec![false; starts.len()];
    for &function in &order {
        let start = starts[function];
        let end = starts.get(function + 1).copied().unwrap_or(n);
        throwing[function] =
            insns[start..end].iter().any(|&i| kfunc::throws(i, kernel))
                || calls[function].iter().any(|&callee| throwing[callee]);
        tail_calling[function] = insns[start..end]
            .iter()
            .any(|i| i.code == 0x85 && i.src == 0 && i.imm == 12)
            || calls[function].iter().any(|&callee| tail_calling[callee]);
    }
    if let Some(entry) = exception_entry {
        let function = function_at(entry);
        if throwing[function] || tail_calling[function] {
            return Err(reject(entry, "exception callback escaping call"));
        }
    }
    for (pc, i) in insns.iter().enumerate() {
        if landing[pc]
            && i.code == 0x18
            && i.src == 4
            && throwing[function_at(target(pc, i64::from(i.imm), n)?)]
        {
            return Err(reject(pc, "exception from callback"));
        }
    }
    let mut packet_mutations = vec![false; starts.len()];
    for &function in &order {
        let start = starts[function];
        let end = starts.get(function + 1).copied().unwrap_or(n);
        packet_mutations[function] = insns[start..end].iter().any(|i| {
            i.code == 0x85 && i.src == 0
                && matches!(i.imm, 9..=13 | 18 | 19 | 31 | 38 | 39 | 43 | 44 | 50 | 54 | 63 | 65 | 73..=76 | 90 | 91 | 143)
                || kfunc::mutates_packet(*i, kernel)
        }) || calls[function].iter().any(|&callee| packet_mutations[callee]);
    }
    let mut call_depths = vec![1usize; starts.len()];
    if extension.is_some_and(|(_, _, changes)| !changes)
        && packet_mutations.iter().any(|&changes| changes)
    {
        return Err(reject(0, "extension packet effects exceed target"));
    }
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
    queue.extend(exception_entry);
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
        if i.code == 0x0d {
            edges[pc].extend(&indirect_edges[function_at(pc)]);
            queue.extend(&indirect_edges[function_at(pc)]);
            continue;
        }
        if (class == 5 || class == 6) && op != 0x80 {
            let delta = if i.code == 0x06 {
                i64::from(i.imm)
            } else {
                i64::from(i.off)
            };
            let destination = target(pc, delta, n)?;
            edges[pc].push(destination);
            queue.push(destination);
            if op == 0 {
                continue;
            }
        }
        if (i.code == 0x85 && i.src == 1) || (i.code == 0x18 && i.src == 4) {
            let destination = target(pc, i64::from(i.imm), n)?;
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
    let mut incoming = vec![0u32; n];
    for (source, destinations) in edges.iter().enumerate() {
        for &destination in destinations {
            incoming[destination] += 1;
            if destination <= source {
                recurrent[destination] = true;
            }
        }
    }
    // Acyclic joins serve again at once. Cyclic joins enter the cache
    // after every pending descendant has completed its admission path.
    let mut degrees = incoming.clone();
    let mut ready = (0..n)
        .filter(|&pc| landing[pc] && degrees[pc] == 0)
        .collect::<Vec<_>>();
    let mut topological = Vec::new();
    while let Some(pc) = ready.pop() {
        topological.push(pc);
        for &next in &edges[pc] {
            degrees[next] -= 1;
            if degrees[next] == 0 {
                ready.push(next);
            }
        }
    }
    let acyclic =
        topological.len() == landing.iter().filter(|&&present| present).count();
    let mut live = vec![0u16; n];
    let mut terminating = vec![acyclic; n];
    if acyclic {
        for &pc in topological.iter().rev() {
            let (reads, writes) = register_access(insns[pc]);
            let after =
                edges[pc].iter().fold(0, |mask, &next| mask | live[next]);
            live[pc] = reads | (after & !writes);
        }
    } else {
        let mut predecessors = vec![Vec::new(); n];
        for (pc, successors) in edges.iter().enumerate() {
            for &next in successors {
                predecessors[next].push(pc);
            }
        }
        let mut exits = Vec::new();
        for (pc, instruction) in insns.iter().enumerate() {
            if landing[pc]
                && (matches!(instruction.code, 0x95 | 0x85)
                    || instruction.code & 7 == 0 && instruction.code != 0x18)
            {
                terminating[pc] = true;
                exits.push(pc);
            }
        }
        while let Some(pc) = exits.pop() {
            for &previous in &predecessors[pc] {
                if !terminating[previous] {
                    terminating[previous] = true;
                    exits.push(previous);
                }
            }
        }
        let mut work = (0..n).collect::<Vec<_>>();
        let mut queued = vec![true; n];
        while let Some(pc) = work.pop() {
            queued[pc] = false;
            let (reads, writes) = register_access(insns[pc]);
            let after =
                edges[pc].iter().fold(0, |mask, &next| mask | live[next]);
            let required = reads | (after & !writes);
            if live[pc] == required {
                continue;
            }
            live[pc] = required;
            for &previous in &predecessors[pc] {
                if !queued[previous] {
                    queued[previous] = true;
                    work.push(previous);
                }
            }
        }
    }
    let disposable_stack =
        insns.iter().enumerate().filter(|(pc, _)| landing[*pc]).all(
            |(_, i)| match i.code & 7 {
                1 => false,
                2 | 3 => i.code & 0xf8 == 0x78 && i.off % 8 == 0,
                0 => i.code == 0x18,
                _ => {
                    i.code != 0x85
                        || i.src == 1
                        || (i.src == 0 && matches!(i.imm, 5 | 7))
                }
            },
        );
    if profile.flags & 16 != 0
        && !matches!(profile.program_type, 2 | 27 | 29 | 31)
        && !(profile.program_type == 26
            && matches!(expected_attach_type, 24..=26 | 28 | 58))
    {
        return Err(reject(0, "sleepable program attachment"));
    }
    if matches!(profile.program_type, 26..=29) {
        tracing::attachment(profile, expected_attach_type, access, kernel)?;
    }
    if ![
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 21,
        22, 23, 24, 25, 26, 27, 29, 30, 31, 32,
    ]
    .contains(&profile.program_type)
    {
        return Err(unsupported(0, "program context policy"));
    }
    if matches!(
        profile.program_type,
        3 | 4
            | 6
            | 9
            | 10
            | 11
            | 12
            | 13
            | 14
            | 15
            | 16
            | 18
            | 19
            | 22
            | 23
            | 25
            | 32
    ) {
        match access.net_capable {
            Some(true) => {}
            Some(false) => return Err(reject(0, "network loading capability")),
            None => return Err(unsupported(0, "network loading capability")),
        }
    }
    if matches!(profile.program_type, 2 | 5 | 7 | 17 | 24 | 26 | 29)
        && !profile.privileged
    {
        return Err(reject(0, "tracing loading privilege"));
    }
    if matches!(profile.program_type, 2 | 7) && abi.is_none() {
        return Err(unsupported(0, "register context ABI"));
    }
    let attach_type = match (profile.program_type, expected_attach_type) {
        (9, 0) => 2,
        (21, 0) => 39,
        _ => expected_attach_type,
    };
    let attachment_allowed = match profile.program_type {
        8 => matches!(attach_type, 0 | 1),
        9 => matches!(attach_type, 2 | 12 | 13 | 34),
        18 => {
            matches!(attach_type, 8..=11 | 14 | 15 | 19 | 20 | 29..=32 | 49..=53)
        }
        30 => attach_type == 36,
        21 => matches!(attach_type, 39 | 40),
        25 => matches!(attach_type, 21 | 22),
        31 => attach_type == 0,
        32 => attach_type == 45,
        _ => true,
    };
    if !attachment_allowed {
        return Err(reject(0, "program attachment type"));
    }
    if profile.program_type == 31 && profile.flags & 16 == 0 {
        return Err(reject(0, "syscall program requires sleepable execution"));
    }
    if profile.flags & !(63 | 128) != 0 {
        return Err(unsupported(0, "program loading flags"));
    }
    // These operands resolve during loading, including those on paths removed
    // by constant propagation. Their metadata belongs to the loading profile.
    if let Some(pc) = metadata_operand {
        return Err(unsupported(pc, "map or BTF loading metadata"));
    }
    let mut relocated = BTreeMap::new();
    for (pc, instruction) in insns.iter().enumerate() {
        if !landing[pc] || instruction.code != 0x18 || instruction.src != 3 {
            continue;
        }
        let kernel = kernel
            .ok_or_else(|| unsupported(pc, "kernel symbol BTF catalog"))?;
        let descriptor = insns[pc + 1].imm;
        let object = if descriptor == 0 {
            0
        } else {
            kernel
                .btf_descriptors
                .iter()
                .find(|(fd, _)| *fd == descriptor)
                .map(|(_, object)| *object)
                .ok_or_else(|| {
                    unsupported(pc, "kernel symbol module descriptor")
                })?
        };
        let target = KernelType {
            object,
            id: instruction.imm.cast_unsigned(),
        };
        let storage = kernel
            .types
            .symbol(target)
            .map_err(|error| btf::type_error(pc, error))?;
        let symbols = kernel
            .symbols
            .ok_or_else(|| unsupported(pc, "kernel symbol availability"))?;
        if !symbols.contains(&target) {
            return Err(reject(pc, "kernel symbol address unavailable"));
        }
        let value = match storage {
            kernel_types::SymbolStorage::Memory(size) => {
                Value::Memory(memory::Region {
                    bounds: Allocation {
                        identity: pc,
                        nullable: false,
                        size,
                        fixed: 0,
                        offset: Number::constant(0),
                    },
                    read_only: true,
                    untrusted: false,
                    rcu: false,
                    fixed_only: false,
                    reference: None,
                    dynptr: None,
                    local_type: None,
                })
            }
            kernel_types::SymbolStorage::PerCpu(target) => {
                Value::PerCpu(target)
            }
            kernel_types::SymbolStorage::Kernel(target) => {
                Value::Kernel(KernelPointer {
                    owner: KernelOwner::Program,
                    target,
                    offset: 0,
                    variable: Number::constant(0),
                    nullable: false,
                    borrowed: false,
                    trusted: Some(false),
                    untrusted: false,
                    rcu: false,
                    reference: None,
                    null_releases: false,
                    identity: pc,
                })
            }
        };
        relocated.insert(pc, value);
    }
    let mut used_maps = BTreeSet::new();
    let mut unidentified_maps = BTreeSet::new();
    let mut cgroup_storage = BTreeMap::new();
    let mut arena = None;
    let mut program_key = None;
    for (pc, i) in insns.iter().enumerate() {
        if !landing[pc] || i.code != 0x18 || !matches!(i.src, 1 | 2 | 5 | 6) {
            continue;
        }
        let maps =
            maps.ok_or_else(|| unsupported(pc, "map loading metadata"))?;
        let descriptor = map_descriptor(pc, i)?;
        let mut candidates = maps
            .iter()
            .enumerate()
            .filter(|(_, m)| m.fd >= 0 && m.fd == descriptor);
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
        if map.map_type != 33 {
            let fields = btf::map_fields(map)?;
            if fields.iter().any(|field| {
                field.lock || field.opaque == Some(btf::Opaque::ResourceLock)
            }) && matches!(profile.program_type, 1 | 2 | 5 | 7 | 17 | 24)
            {
                return Err(reject(pc, "spin lock map program type"));
            }
        }
        if map.ifindex != 0
            || map.extra != 0 && !matches!(map.map_type, 30 | 33)
        {
            return Err(unsupported(pc, "map loading attachment semantics"));
        }
        if map.exclusive_program {
            let expected = map.exclusive_key.ok_or_else(|| {
                unsupported(pc, "exclusive map program identity")
            })?;
            let actual = program_key.get_or_insert_with(|| {
                let mut state = Context::new(&SHA256);
                let mut map_operand = false;
                for bytes in image.as_chunks::<8>().0 {
                    let mut word = *bytes;
                    if !map_operand
                        && word[0] == 0x18
                        && matches!(word[1] >> 4, 1 | 2)
                    {
                        map_operand = true;
                        word[4..].fill(0);
                    } else if map_operand && word[..4] == [0; 4] {
                        map_operand = false;
                        word[4..].fill(0);
                    } else {
                        map_operand = false;
                    }
                    state.update(&word);
                }
                let mut key = [0; 32];
                key.copy_from_slice(state.finish().as_ref());
                key
            });
            if *actual != expected {
                return Err(reject(pc, "exclusive map program access"));
            }
        }
        if !(1..=34).contains(&map.map_type) {
            return Err(unsupported(pc, "map kind loading policy"));
        }
        if map.map_type == 26 {
            return Err(reject(pc, "operator table map program use"));
        }
        if map.map_type == 33 {
            if arena
                .replace(index)
                .is_some_and(|previous| previous != index)
            {
                return Err(reject(pc, "multiple arena maps"));
            }
            if !profile.privileged || !profile.bpf_capable {
                return Err(reject(pc, "arena loading capabilities"));
            }
            if matches!(stack_mode, StackMode::Interpreter) {
                return Err(reject(pc, "arena requires JIT execution"));
            }
            if abi != Some(ContextAbi::X86_64) {
                return Err(unsupported(pc, "arena JIT architecture"));
            }
            match map.arena_bounds {
                Some((0, _)) => return Err(reject(pc, "arena user address")),
                Some((start, end)) if end > start => {}
                Some(_) => return Err(unsupported(pc, "arena mapping extent")),
                None => return Err(unsupported(pc, "arena mapping metadata")),
            }
        }
        if matches!(map.map_type, 19 | 21)
            && cgroup_storage
                .insert(map.map_type, index)
                .is_some_and(|previous| previous != index)
        {
            return Err(reject(pc, "multiple cgroup storage maps of one kind"));
        }
        if profile.flags & 16 != 0
            && !matches!(
                map.map_type,
                1 | 2
                    | 3
                    | 5
                    | 6
                    | 9
                    | 10
                    | 12
                    | 13
                    | 22
                    | 23
                    | 24
                    | 27
                    | 28
                    | 29
                    | 31
                    | 32
                    | 33
                    | 34
            )
        {
            return Err(reject(pc, "sleepable event map access"));
        }
        let value = if matches!(i.src, 1 | 5) {
            Value::Map(index)
        } else {
            if matches!(map.map_type, 3 | 4 | 27) {
                return Err(reject(pc, "event map direct value relocation"));
            }
            if !matches!(map.map_type, 2 | 33 | 34) {
                return Err(unsupported(
                    pc,
                    "map-specific direct value loading",
                ));
            }
            let offset = insns[pc + 1].imm.cast_unsigned();
            if if map.map_type == 33 {
                let (start, end) = map.arena_bounds.unwrap();
                u64::from(offset) > end - start
            } else if map.map_type == 34 {
                !offset.is_multiple_of(8)
                    || u64::from(offset) >= u64::from(map.max_entries) * 8
            } else {
                map.max_entries != 1 || offset >= map.value_size
            } {
                return Err(reject(pc, "direct map value relocation bounds"));
            }
            if map.map_type == 33 {
                Value::Scalar(None)
            } else {
                Value::MapElement {
                    map: index,
                    offset: i64::from(offset),
                    identity: 0,
                }
            }
        };
        relocated.insert(pc, value);
    }
    for (&pc, value) in &relocated {
        let Value::Map(index) = *value else { continue };
        let maps = maps.unwrap();
        let map = &maps[index];
        if !matches!(map.map_type, 3 | 14 | 16) {
            continue;
        }
        let binding = map
            .programs
            .ok_or_else(|| unsupported(pc, "program map ownership"))?;
        let MapPrograms::Bound {
            program_type,
            jited,
            xdp_has_frags,
            sleepable,
            expected_attach_type: owner_attach,
            storage_cookies,
            attachment_prototype,
        } = binding
        else {
            continue;
        };
        if program_type != profile.program_type
            || jited != !matches!(stack_mode, StackMode::Interpreter)
            || xdp_has_frags != (profile.flags & 32 != 0)
            || sleepable != (profile.flags & 16 != 0)
            || map.map_type == 3 && owner_attach != expected_attach_type
        {
            return Err(reject(pc, "program map ownership mismatch"));
        }
        for (slot, kind) in [19, 21].into_iter().enumerate() {
            if let Some(&index) = cgroup_storage.get(&kind) {
                let cookie = maps[index].storage_cookie.ok_or_else(|| {
                    unsupported(pc, "cgroup storage ownership metadata")
                })?;
                if cookie != 0 && cookie != storage_cookies[slot] {
                    return Err(reject(
                        pc,
                        "program map cgroup storage mismatch",
                    ));
                }
            }
        }
        if matches!(profile.program_type, 26..=29) {
            let prototype = access.attachment_prototype.ok_or_else(|| {
                unsupported(pc, "program map attachment prototype")
            })?;
            if prototype != attachment_prototype {
                return Err(reject(pc, "program map attachment mismatch"));
            }
        }
    }
    let mut state = State {
        pc: 0,
        regs: [Value::Unset; 11],
        frames: vec![Frame::new(0, 0, [Value::Unset; 4])],
        references: BTreeSet::new(),
        context_references: BTreeMap::new(),
        object_layouts: BTreeMap::new(),
        map_origins: BTreeMap::new(),
        modified_context: false,
        may_goto_depth: 0,
        locks: Vec::new(),
        irq: Vec::new(),
        inherited_irq: false,
        rcu_depth: 0,
        inherited_rcu: false,
        preempt_depth: 0,
        inherited_preempt: false,
        buffer_access: [0; 2],
        syscall_access: 0,
    };
    if profile.program_type == 27 {
        for argument in kernel
            .and_then(|kernel| kernel.context_arguments)
            .unwrap_or_default()
        {
            if argument.refcounted {
                let reference = usize::MAX - 1024 - argument.offset.to_usize();
                state.context_references.insert(argument.offset, reference);
                state.references.insert(reference);
            }
        }
        if !state.context_references.is_empty()
            && insns.iter().any(|instruction| {
                instruction.code == 0x85
                    && instruction.src == 0
                    && instruction.imm == 12
            })
        {
            return Err(reject(0, "referenced operator tail call"));
        }
    }
    if extension.is_some() {
        let function = functions
            .as_ref()
            .and_then(|functions| functions.first())
            .ok_or_else(|| reject(0, "extension entry function metadata"))?;
        if !function.scalar_return {
            return Err(reject(0, "extension scalar return type"));
        }
        let count = function
            .argument_count
            .ok_or_else(|| unsupported(0, "extension entry arguments"))?;
        for argument in 0..count {
            let identity = usize::MAX - argument;
            state.regs[argument + 1] =
                if function.dynptr_arguments & (1 << argument) != 0 {
                    Value::Dynptr(dynptr::Object::formal(identity))
                } else if let Some((size, nullable, untrusted)) =
                    function.memory_arguments[argument]
                {
                    Value::Memory(memory::Region {
                        bounds: Allocation {
                            identity,
                            nullable,
                            size,
                            fixed: 0,
                            offset: Number::constant(0),
                        },
                        read_only: false,
                        untrusted,
                        rcu: false,
                        fixed_only: false,
                        reference: None,
                        dynptr: None,
                        local_type: None,
                    })
                } else if let Some((target, nullable, trusted)) =
                    function.kernel_arguments[argument]
                {
                    Value::Kernel(KernelPointer {
                        owner: KernelOwner::Program,
                        target,
                        offset: 0,
                        variable: Number::constant(0),
                        nullable,
                        borrowed: true,
                        trusted: Some(trusted),
                        untrusted: !trusted,
                        rcu: false,
                        reference: None,
                        null_releases: false,
                        identity,
                    })
                } else if function.context_arguments & (1 << argument) != 0 {
                    Value::Context(0)
                } else {
                    Value::numeric(Number::unknown(), identity)
                };
        }
    } else {
        state.regs[1] = Value::Context(0);
    }
    state.regs[10] = Value::Stack {
        frame: 0,
        offset: 0,
    };
    let mut stack_depths = vec![0usize; starts.len()];
    let thresholds = scalar::Thresholds::new(
        insns
            .iter()
            .filter(|instruction| {
                matches!(instruction.code & 7, 5 | 6)
                    && instruction.code & 8 == 0
                    && !matches!(
                        instruction.code & 0xf0,
                        0 | 0x80 | 0x90 | 0xe0
                    )
            })
            .flat_map(|instruction| {
                let value = if instruction.code & 7 == 6 {
                    u64::from(instruction.imm.cast_unsigned())
                } else {
                    i64::from(instruction.imm).cast_unsigned()
                };
                [value.wrapping_sub(1), value, value.wrapping_add(1)]
            }),
    );
    let mut pending: Vec<(State, Option<usize>)> = Vec::new();
    if let Some(entry) = exception_entry {
        let mut callback = state.clone();
        callback.pc = entry;
        callback.frames =
            vec![Frame::new(function_at(entry), 0, [Value::Unset; 4])];
        callback.regs.fill(Value::Unset);
        callback.regs[1] = Value::numeric(Number::unknown(), usize::MAX);
        callback.regs[10] = Value::Stack {
            frame: 0,
            offset: 0,
        };
        callback.references.clear();
        callback.context_references.clear();
        pending.push((callback, None));
    }
    pending.push((state, None));
    let mut seen = BTreeMap::new();
    let mut recurrent_states: Vec<State> = Vec::new();
    // Unprivileged pointer arithmetic carries a per-instruction speculative
    // masking window. Every distinct range must reach that instruction so
    // the window is checked across paths before a completed path is reused.
    let mut joins = cache::Joins::new(profile.privileged);
    let mut closing_joins: Vec<(usize, State)> = Vec::new();
    let mut callbacks = BTreeSet::new();
    let mut global_functions = BTreeSet::new();
    let mut async_callbacks = BTreeSet::new();
    let mut loop_sites = BTreeMap::new();
    let mut kernel_loads = BTreeSet::new();
    let mut tracepoint_context_loads = BTreeSet::new();
    let mut context_reads = BTreeSet::new();
    let mut executed = vec![false; n];
    let mut required_tracepoint_buffer = 0u32;
    let mut required_iterator_buffers = [0u32; 2];
    let mut required_syscall_context = 0u32;
    let mut ancestry: Vec<(usize, Option<usize>, usize)> = Vec::new();
    let mut access_kinds = vec![0u8; n];
    let mut arithmetic_windows = vec![None; n];
    let mut tail_maps: Vec<Option<usize>> = vec![None; n];
    let mut completed = 0;
    let mut steps = 0;
    'states: loop {
        while closing_joins
            .last()
            .is_some_and(|(depth, _)| *depth == pending.len())
        {
            let (_, key) = closing_joins.pop().unwrap();
            joins.insert(key);
        }
        let Some((mut state, mut parent)) = pending.pop() else {
            break;
        };
        required_syscall_context =
            required_syscall_context.max(mem::take(&mut state.syscall_access));
        for (required, accessed) in required_iterator_buffers
            .iter_mut()
            .zip(mem::take(&mut state.buffer_access))
        {
            *required = (*required).max(accessed);
        }
        let pc = state.pc;
        executed[pc] = true;
        if insns[pc].code == 0x18 {
            executed[pc + 1] = true;
        }
        if !terminating[pc] {
            return Err(reject(pc, "control-flow component has no exit"));
        }
        let cache_budget = profile.state_limit.saturating_sub(
            seen.len()
                + ancestry.len()
                + pending.len()
                + callbacks.len()
                + closing_joins.len()
                + 1,
        );
        while joins.len() > cache_budget {
            joins.pop_first();
        }
        if seen.len()
            + joins.len()
            + ancestry.len()
            + pending.len()
            + callbacks.len()
            + async_callbacks.len()
            + closing_joins.len()
            >= profile.state_limit
            || steps >= profile.step_limit
        {
            return Err(Box::new(Decision {
                disposition: Disposition::Resource,
                instruction: pc,
                reason: if steps >= profile.step_limit {
                    "instruction work limit"
                } else {
                    "state limit"
                },
                states: steps,
                inline_loops: Vec::new(),
                kernel_loads: Vec::new(),
                arena_accesses: Vec::new(),
                tracepoint_context_loads: Vec::new(),
                context_reads: Vec::new(),
                dead_instructions: Vec::new(),
                socket_loads: Vec::new(),
                required_tracepoint_buffer: 0,
                required_iterator_buffers: [0; 2],
                required_syscall_context: 0,
                executable: None,
            }));
        }
        if incoming[pc] > 1 && cache_budget != 0 {
            let key =
                canonical_state(state.clone(), live[pc], disposable_stack);
            if joins.contains(&key) {
                continue;
            }
            if acyclic {
                if joins.len() == cache_budget {
                    joins.pop_first();
                }
                joins.insert(key);
            } else {
                closing_joins.push((pending.len(), key));
            }
        }
        steps += 1;
        let iterator_next = iterator::next(insns[pc], profile, kernel);
        if (recurrent[pc] || insns[pc].code == 0xe5 || iterator_next)
            && !acyclic
        {
            if insns[pc].code == 0xe5
                || iterator_next && iterator::active(&state)
            {
                rebase_numbers(&mut state);
                let mut ancestor = parent;
                while let Some(index) = ancestor {
                    let (earlier, predecessor, depth) = ancestry[index];
                    let previous = &recurrent_states[earlier];
                    if previous.pc == pc && depth != state.may_goto_depth {
                        widen_break_state(
                            &mut state,
                            previous,
                            live[pc],
                            &thresholds,
                        );
                        break;
                    }
                    ancestor = predecessor;
                }
            }
            let next_id = seen.len();
            let key = canonical_state(state.clone(), live[pc], false);
            let id = *seen.entry(key.clone()).or_insert(next_id);
            if id == recurrent_states.len() {
                recurrent_states.push(key);
            }
            let mut ancestor = parent;
            while let Some(index) = ancestor {
                let (earlier, predecessor, depth) = ancestry[index];
                if earlier == id {
                    if depth == state.may_goto_depth {
                        return Err(reject(
                            pc,
                            "recurrent state on active path",
                        ));
                    }
                    if insns[pc].code == 0xe5 || iterator_next {
                        continue 'states;
                    }
                }
                ancestor = predecessor;
            }
            ancestry.push((id, parent, state.may_goto_depth));
            parent = Some(ancestry.len() - 1);
        }
        let original = insns[pc];
        let i = original.ordered_memory().unwrap_or(original);
        let ordered = i.code != original.code;
        let profile = Profile {
            flags: (match state.frames[0].asynchronous {
                Some(Asynchronous::Timer) => profile.flags & !16,
                Some(_) => profile.flags | 16,
                None => profile.flags,
            }) | u32::from(ordered),
            ..profile
        };
        if ordered {
            let base =
                state.regs[if original.imm == 0x100 { i.src } else { i.dst }];
            if matches!(
                base,
                Value::Context(_)
                    | Value::ContextRange { .. }
                    | Value::Packet { .. }
                    | Value::PacketVariable { .. }
                    | Value::PacketEnd
                    | Value::TraceBuffer { .. }
                    | Value::Socket { .. }
            ) {
                return Err(reject(pc, "atomic memory pointer kind"));
            }
            if matches!(base, Value::Memory(region) if region.fixed_only || region.untrusted)
            {
                return Err(reject(pc, "atomic memory pointer kind"));
            }
            let address = match base {
                Value::Stack { offset, .. }
                | Value::MapElement { offset, .. } => {
                    Some(Number::constant(offset.cast_unsigned()))
                }
                Value::StackRange { fixed, offset, .. }
                | Value::MapRange { fixed, offset, .. } => {
                    Some(offset.displaced(fixed))
                }
                Value::Kernel(pointer) => {
                    Some(pointer.variable.displaced(pointer.offset))
                }
                _ => None,
            };
            let width = match i.code & 0x18 {
                0x10 => 1,
                0x08 => 2,
                0 => 4,
                _ => 8,
            };
            if address.is_some_and(|address| {
                let address = address.displaced(i64::from(i.off));
                (address.value | address.mask) & (width - 1) != 0
            }) {
                return Err(reject(pc, "atomic memory alignment"));
            }
        }
        let class = i.code & 7;
        let op = i.code & 0xf0;
        let reg = i.code & 8 != 0;
        let wide = class == 7;
        if class == 4 || class == 7 {
            arithmetic_fields(i, pc)?;
        }
        let read = |regs: &[Value; 11], r: usize| {
            if regs[r] == Value::Unset {
                Err(reject(pc, "uninitialized register"))
            } else {
                Ok(regs[r])
            }
        };
        let mut next = pc + 1;
        if i.code == 0x18 {
            if let Some(value) = relocated.get(&pc) {
                state.regs[i.dst] = *value;
            } else if i.src == 4 {
                let entry = target(pc, i64::from(i.imm), n)?;
                let functions = functions.as_ref().ok_or_else(|| {
                    unsupported(pc, "function BTF loading metadata")
                })?;
                let function = functions
                    .get(function_at(entry))
                    .ok_or_else(|| reject(pc, "missing function BTF"))?;
                if function.linkage != 0 {
                    return Err(reject(pc, "callback function linkage"));
                }
                state.regs[i.dst] = Value::Function(entry);
            } else if i.src != 0 {
                return Err(unsupported(
                    pc,
                    "relocated map, function, or BTF operand",
                ));
            } else {
                state.regs[i.dst] = Value::Scalar(Some(
                    u64::from(i.imm.cast_unsigned())
                        | (u64::from(insns[pc + 1].imm.cast_unsigned()) << 32),
                ));
            }
            next += 1;
        } else if class == 4 || class == 7 {
            let source = if reg && op != 0xd0 {
                read(&state.regs, i.src)?
            } else {
                Value::Scalar(Some(i64::from(i.imm).cast_unsigned()))
            };
            if op == 0xb0 {
                state.regs[i.dst] = if i.off == 1 {
                    if arena.is_none() {
                        return Err(reject(
                            pc,
                            "arena conversion requires arena map",
                        ));
                    }
                    if i.imm == 1 {
                        Value::Arena
                    } else {
                        Value::Scalar(None)
                    }
                } else {
                    match source {
                        Value::Bounded {
                            number,
                            identity,
                            offset,
                        } => {
                            if i.off == 0
                                && (wide || number.hi <= u64::from(u32::MAX))
                            {
                                Value::Bounded {
                                    number: number.moved(i),
                                    identity,
                                    offset,
                                }
                            } else {
                                Value::numeric(number.moved(i), steps << 4)
                            }
                        }
                        Value::Scalar(value) => Value::Scalar(value.map(|v| {
                            let v = match i.off {
                                8 => i64::from(
                                    v.low_half()
                                        .low_half()
                                        .low_half()
                                        .cast_signed(),
                                )
                                .cast_unsigned(),
                                16 => i64::from(
                                    v.low_half().low_half().cast_signed(),
                                )
                                .cast_unsigned(),
                                32 => i64::from(v.low_half().cast_signed())
                                    .cast_unsigned(),
                                _ => v,
                            };
                            if wide { v } else { u64::from(v.low_half()) }
                        })),
                        value if wide && i.off == 0 => value,
                        _ => {
                            if profile.privileged {
                                Value::numeric(
                                    if wide {
                                        Number::unknown()
                                    } else {
                                        Number::loaded(4, false)
                                    },
                                    steps << 4,
                                )
                            } else {
                                return Err(reject(pc, "partial pointer copy"));
                            }
                        }
                    }
                };
            } else {
                let mut destination = read(&state.regs, i.dst)?;
                let mut source = source;
                if destination == Value::Arena && !matches!(op, 0x80 | 0xd0) {
                    state.pc = next;
                    pending.push((state, parent));
                    continue;
                }
                if profile.privileged
                    && matches!(op, 0x80 | 0xd0)
                    && destination.number().is_none()
                {
                    state.regs[i.dst] =
                        Value::numeric(Number::unknown(), steps << 4);
                    state.pc = next;
                    pending.push((state, parent));
                    continue;
                }
                if matches!(op, 0x40 | 0x50)
                    && source.number().and_then(Number::exact).is_some()
                    && let Some(number) = destination.number()
                {
                    let low_only = if number.signed_bounds() == (-1, 0) {
                        Some(false)
                    } else if number.signed_bounds32() == (-1, 0) {
                        Some(true)
                    } else {
                        None
                    };
                    if let Some(low_only) = low_only {
                        for value in [
                            0,
                            if low_only {
                                u64::from(u32::MAX)
                            } else {
                                u64::MAX
                            },
                        ] {
                            if let Some(narrowed) = number
                                .intersect(Number::constant(value), low_only)
                            {
                                let mut branch = state.clone();
                                if refine_number(
                                    &mut branch,
                                    i.dst,
                                    narrowed,
                                    (steps << 4) | 1,
                                ) {
                                    pending.push((branch, parent));
                                }
                            }
                        }
                        continue;
                    }
                }
                if !profile.privileged && reg && matches!(op, 0 | 0x10) {
                    let window = match (destination.number(), source.number()) {
                        (Some(_), Some(_)) => (0u8, 0u64),
                        (None, Some(number)) | (Some(number), None) => {
                            let (lo, hi) = number.signed_bounds();
                            if lo < 0 && hi >= 0 {
                                return Err(reject(
                                    pc,
                                    "pointer offset crosses sign boundary",
                                ));
                            }
                            let limit = if lo < 0 {
                                lo.unsigned_abs()
                            } else {
                                hi.cast_unsigned()
                            };
                            let flags = 1
                                | (u8::from(destination.number().is_some())
                                    << 1)
                                | (u8::from(number.exact().is_some()) << 2)
                                | (u8::from(lo < 0) << 3);
                            (flags, limit)
                        }
                        _ => {
                            return Err(reject(
                                pc,
                                "pointer arithmetic operation",
                            ));
                        }
                    };
                    if arithmetic_windows[pc].is_some_and(|old| old != window) {
                        return Err(reject(
                            pc,
                            "incompatible pointer arithmetic across paths",
                        ));
                    }
                    arithmetic_windows[pc] = Some(window);
                }
                if destination.number().is_none() || source.number().is_none() {
                    let both = destination.number().is_none()
                        && source.number().is_none();
                    if op == 0x10 && profile.privileged && (both || !wide) {
                        state.regs[i.dst] =
                            Value::numeric(Number::unknown(), steps << 4);
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                    if both || !wide || !matches!(op, 0 | 0x10) {
                        return Err(reject(pc, "pointer arithmetic operation"));
                    }
                    if destination.number().is_some() {
                        if op != 0 {
                            return Err(reject(pc, "scalar subtracts pointer"));
                        }
                        core::mem::swap(&mut destination, &mut source);
                    }
                    if !profile.privileged
                        && reg
                        && matches!(
                            destination,
                            Value::Context(_)
                                | Value::ContextRange { .. }
                                | Value::Map(_)
                                | Value::InnerMap { .. }
                        )
                    {
                        return Err(reject(
                            pc,
                            "unprivileged pointer arithmetic kind",
                        ));
                    }
                    if destination.map_handle().is_some()
                        && (op != 0
                            || source.number().and_then(Number::exact)
                                != Some(0))
                    {
                        return Err(reject(
                            pc,
                            "map object pointer arithmetic",
                        ));
                    }
                }
                if wide && matches!(op, 0 | 0x10) {
                    let context = match destination {
                        Value::Context(fixed) => {
                            Some((fixed, Number::constant(0)))
                        }
                        Value::ContextRange { fixed, offset } => {
                            Some((fixed, offset))
                        }
                        _ => None,
                    };
                    if let (Some((fixed, offset)), Some(number)) =
                        (context, source.number())
                    {
                        let offset = Number::arithmetic(offset, number, i);
                        state.regs[i.dst] = if let Some(offset) = offset.exact()
                        {
                            Value::Context(
                                fixed
                                    .checked_add(offset.cast_signed())
                                    .ok_or_else(|| {
                                        reject(
                                            pc,
                                            "context pointer offset overflow",
                                        )
                                    })?,
                            )
                        } else {
                            Value::ContextRange { fixed, offset }
                        };
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                    if matches!(
                        destination,
                        Value::PacketEnd
                            | Value::Socket { .. }
                            | Value::Dynptr(_)
                    ) {
                        return Err(reject(pc, "immutable pointer arithmetic"));
                    }
                }
                if let (Some((frame, fixed, offset)), Some(number)) =
                    (destination.stack_address(), source.number())
                {
                    if op != 0 {
                        return Err(reject(pc, "stack pointer subtraction"));
                    }
                    let (fixed, offset) = if let Some(value) = number.exact() {
                        (
                            fixed.checked_add(value.cast_signed()).ok_or_else(
                                || {
                                    reject(
                                        pc,
                                        "stack pointer arithmetic overflow",
                                    )
                                },
                            )?,
                            offset,
                        )
                    } else {
                        (fixed, Number::arithmetic(offset, number, i))
                    };
                    for value in [offset, number] {
                        let (lo, hi) = value.signed_bounds();
                        if lo <= -(1 << 29) || hi >= 1 << 29 {
                            return Err(reject(
                                pc,
                                "stack pointer arithmetic range",
                            ));
                        }
                    }
                    if fixed <= -(1 << 29) || fixed >= 1 << 29 {
                        return Err(reject(
                            pc,
                            "stack pointer arithmetic range",
                        ));
                    }
                    if let Some(value) = offset.exact() {
                        let offset = fixed
                            .checked_add(value.cast_signed())
                            .ok_or_else(|| {
                                reject(pc, "stack pointer arithmetic overflow")
                            })?;
                        if !profile.privileged && !(-512..0).contains(&offset) {
                            return Err(reject(
                                pc,
                                "unprivileged stack pointer bounds",
                            ));
                        }
                        state.regs[i.dst] = Value::Stack { frame, offset };
                    } else {
                        if !profile.privileged {
                            return Err(reject(
                                pc,
                                "unprivileged variable stack offset",
                            ));
                        }
                        state.regs[i.dst] = Value::StackRange {
                            frame,
                            fixed,
                            offset,
                        };
                    }
                    state.pc = next;
                    pending.push((state, parent));
                    continue;
                }
                if wide && matches!(op, 0 | 0x10) {
                    if let (
                        Some((
                            metadata,
                            mut offset,
                            mut range,
                            mut variable,
                            mut identity,
                        )),
                        Some(number),
                    ) = (destination.packet_address(), source.number())
                    {
                        if let Some(value) = number.exact() {
                            offset = if op == 0 {
                                offset.checked_add(value.cast_signed())
                            } else {
                                offset.checked_sub(value.cast_signed())
                            }
                            .ok_or_else(|| {
                                reject(pc, "packet pointer offset overflow")
                            })?;
                        } else {
                            variable = Number::arithmetic(variable, number, i);
                            identity = steps;
                            range = 0;
                        }
                        if !(-(1 << 29)..(1 << 29)).contains(&offset) {
                            return Err(reject(
                                pc,
                                "packet pointer offset range",
                            ));
                        }
                        state.regs[i.dst] = if identity == 0 {
                            Value::Packet {
                                metadata,
                                offset,
                                range,
                            }
                        } else {
                            Value::PacketVariable {
                                metadata,
                                offset,
                                range,
                                variable,
                                identity,
                            }
                        };
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                    if let (
                        Value::TraceBuffer {
                            mut fixed,
                            mut offset,
                        },
                        Some(number),
                    ) = (destination, source.number())
                    {
                        if let Some(value) = number.exact() {
                            fixed = if op == 0 {
                                fixed.checked_add(value.cast_signed())
                            } else {
                                fixed.checked_sub(value.cast_signed())
                            }
                            .ok_or_else(|| {
                                reject(pc, "tracepoint pointer offset overflow")
                            })?;
                            if !(-(1 << 29)..(1 << 29)).contains(&fixed) {
                                return Err(reject(
                                    pc,
                                    "tracepoint pointer offset range",
                                ));
                            }
                        } else {
                            offset = Number::arithmetic(offset, number, i);
                        }
                        state.regs[i.dst] =
                            Value::TraceBuffer { fixed, offset };
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                    if let (Value::Memory(mut region), Some(number)) =
                        (destination, source.number())
                    {
                        if region.untrusted
                            && region.local_type.is_none()
                            && !region.bounds.nullable
                        {
                            state.regs[i.dst] = Value::Memory(region);
                            state.pc = next;
                            pending.push((state, parent));
                            continue;
                        }
                        if region.fixed_only && number.exact().is_none() {
                            return Err(reject(
                                pc,
                                "memory pointer variable offset",
                            ));
                        }
                        region.bounds =
                            region.bounds.arithmetic(pc, number, i, profile)?;
                        state.regs[i.dst] = Value::Memory(region);
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                    if let (Value::Buffer(mut buffer), Some(number)) =
                        (destination, source.number())
                    {
                        if buffer.nullable {
                            return Err(reject(
                                pc,
                                "nullable buffer arithmetic",
                            ));
                        }
                        if let Some(value) = number.exact() {
                            buffer.fixed = if op == 0 {
                                buffer.fixed.checked_add(value.cast_signed())
                            } else {
                                buffer.fixed.checked_sub(value.cast_signed())
                            }
                            .filter(|fixed| {
                                (-(1 << 29)..(1 << 29)).contains(fixed)
                            })
                            .ok_or_else(|| {
                                reject(pc, "buffer pointer offset range")
                            })?;
                        } else {
                            buffer.offset =
                                Number::arithmetic(buffer.offset, number, i);
                        }
                        state.regs[i.dst] = Value::Buffer(buffer);
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                    if let (Value::Ring(allocation), Some(number)) =
                        (destination, source.number())
                    {
                        state.regs[i.dst] = Value::Ring(
                            allocation.arithmetic(pc, number, i, profile)?,
                        );
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                    if let (Some((map, fixed, offset)), Some(number)) =
                        (destination.map_address(), source.number())
                    {
                        let (fixed, result) = if let Some(value) =
                            number.exact()
                        {
                            let value = value.cast_signed();
                            let fixed = if op == 0 {
                                fixed.checked_add(value)
                            } else {
                                fixed.checked_sub(value)
                            }
                            .ok_or_else(|| {
                                reject(pc, "map pointer arithmetic overflow")
                            })?;
                            (fixed, offset)
                        } else {
                            (fixed, Number::arithmetic(offset, number, i))
                        };
                        if fixed <= -(1 << 29) || fixed >= 1 << 29 {
                            return Err(reject(
                                pc,
                                "map pointer arithmetic range",
                            ));
                        }
                        for value in [offset, number, result] {
                            let (lo, _) = value.signed_bounds();
                            if lo <= -(1 << 29) || lo >= 1 << 29 {
                                return Err(reject(
                                    pc,
                                    "map pointer arithmetic range",
                                ));
                            }
                        }
                        let (lo, hi) = result.displaced(fixed).signed_bounds();
                        if !profile.privileged
                            && (lo < 0
                                || hi
                                    >= i64::from(maps.unwrap()[map].value_size))
                        {
                            return Err(reject(
                                pc,
                                "unprivileged map pointer bounds",
                            ));
                        }
                        state.regs[i.dst] = Value::mapped(
                            map,
                            fixed,
                            result,
                            destination.map_identity().unwrap(),
                        );
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                }
                if let (Value::Kernel(mut pointer), Some(number)) =
                    (destination, source.number())
                {
                    if pointer.nullable {
                        return Err(reject(
                            pc,
                            "nullable kernel pointer arithmetic",
                        ));
                    }
                    if number.exact().is_none() {
                        pointer.variable =
                            Number::arithmetic(pointer.variable, number, i);
                        state.regs[i.dst] = Value::Kernel(pointer);
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                }
                match (destination.scalar(), source.scalar()) {
                    (Some(a), Some(b)) => {
                        state.regs[i.dst] = if reg
                            && i.src == i.dst
                            && [0x10, 0xa0].contains(&op)
                        {
                            Value::Scalar(Some(0))
                        } else {
                            let _ = (a, b);
                            let number = Number::arithmetic(
                                destination.number().unwrap(),
                                source.number().unwrap(),
                                i,
                            );
                            let delta = source
                                .number()
                                .and_then(Number::exact)
                                .and_then(|value| {
                                    let value = value.cast_signed();
                                    if op == 0x10 {
                                        value.checked_neg()
                                    } else {
                                        Some(value)
                                    }
                                })
                                .and_then(|value| i32::try_from(value).ok());
                            if let (
                                Value::Bounded {
                                    identity,
                                    offset: None,
                                    ..
                                },
                                Some(delta),
                            ) = (destination, delta)
                                && matches!(op, 0 | 0x10)
                                && identity != usize::MAX
                            {
                                Value::Bounded {
                                    number,
                                    identity,
                                    offset: Some((delta, wide)),
                                }
                            } else {
                                Value::numeric(number, steps << 4)
                            }
                        };
                    }
                    (None, Some(Some(b)))
                        if wide && [0, 0x10].contains(&op) =>
                    {
                        let delta = if op == 0 {
                            b.cast_signed()
                        } else {
                            b.to_i64().wrapping_neg()
                        };
                        state.regs[i.dst] = match destination {
                            value
                            @ (Value::Map(_) | Value::InnerMap { .. })
                                if op == 0 && delta == 0 =>
                            {
                                value
                            }
                            Value::MapElementOrNull { .. } => {
                                return Err(reject(
                                    pc,
                                    "nullable map arithmetic",
                                ));
                            }
                            Value::Kernel(mut pointer) => {
                                if pointer.nullable {
                                    return Err(reject(
                                        pc,
                                        "nullable kernel pointer arithmetic",
                                    ));
                                }
                                pointer.offset = pointer
                                    .offset
                                    .checked_add(delta)
                                    .ok_or_else(|| {
                                        reject(
                                            pc,
                                            "kernel pointer offset overflow",
                                        )
                                    })?;
                                if !(-(1 << 29)..(1 << 29))
                                    .contains(&pointer.offset)
                                {
                                    return Err(unsupported(
                                        pc,
                                        "kernel pointer offset range",
                                    ));
                                }
                                Value::Kernel(pointer)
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
                            Value::Packet {
                                metadata,
                                offset,
                                range,
                            } => {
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
                                Value::Packet {
                                    metadata,
                                    offset,
                                    range,
                                }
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
            let base =
                read(&state.regs, if class == 1 { i.src } else { i.dst })?;
            if matches!(base, Value::User(_) | Value::PerCpu(_)) {
                return Err(reject(pc, "direct tagged address space access"));
            }
            let kind = if matches!(
                base,
                Value::Context(_) | Value::ContextRange { .. }
            ) {
                1
            } else if base == Value::Arena {
                3
            } else if let Value::Socket { tcp, xdp, .. } = base {
                if xdp {
                    6
                } else if tcp {
                    5
                } else {
                    4
                }
            } else {
                2
            };
            if access_kinds[pc] != 0 && access_kinds[pc] != kind {
                return Err(reject(
                    pc,
                    "memory instruction mixes distinct address spaces",
                ));
            }
            access_kinds[pc] = kind;
            if base == Value::Arena {
                if class == 1 {
                    state.regs[i.dst] = Value::numeric(
                        Number::loaded(width, i.code & 0xe0 == 0x80),
                        steps << 4,
                    );
                } else if class == 3 {
                    read(&state.regs, i.src)?;
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if let Value::Buffer(buffer) = base {
                buffer.access(
                    &mut state,
                    i64::from(i.off),
                    width,
                    class != 1,
                    profile.flags & 1 != 0,
                )?;
                if class == 1 {
                    state.regs[i.dst] = Value::numeric(
                        Number::loaded(width, i.code & 0xe0 == 0x80),
                        steps << 4,
                    );
                } else if class == 3
                    && read(&state.regs, i.src)?.scalar().is_none()
                    && !profile.privileged
                {
                    return Err(reject(pc, "buffer pointer leakage"));
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if let Value::TraceBuffer { fixed, offset } = base {
                if offset.exact() != Some(0) {
                    return Err(reject(
                        pc,
                        "tracepoint buffer variable offset",
                    ));
                }
                let start = fixed
                    .checked_add(i64::from(i.off))
                    .filter(|&start| start >= 0)
                    .ok_or_else(|| {
                        reject(pc, "tracepoint buffer negative offset")
                    })?;
                let end = start
                    .checked_add(width.to_i64())
                    .filter(|&end| end <= i64::from(i32::MAX))
                    .ok_or_else(|| {
                        reject(pc, "tracepoint buffer extent overflow")
                    })?;
                if profile.flags & 1 != 0
                    && !start.to_usize().is_multiple_of(width)
                {
                    return Err(reject(pc, "tracepoint buffer alignment"));
                }
                required_tracepoint_buffer = required_tracepoint_buffer
                    .max(end.cast_unsigned().low_half());
                if class == 1 {
                    state.regs[i.dst] = Value::numeric(
                        Number::loaded(width, i.code & 0xe0 == 0x80),
                        steps << 4,
                    );
                } else if class == 3
                    && read(&state.regs, i.src)?.scalar().is_none()
                    && !profile.privileged
                {
                    return Err(reject(
                        pc,
                        "tracepoint buffer pointer leakage",
                    ));
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if let Value::Memory(region) = base {
                if region.local_type.is_some() && !profile.privileged {
                    return Err(reject(pc, "local object access capability"));
                }
                region.access(
                    &state,
                    i64::from(i.off),
                    width,
                    class != 1,
                    profile.flags & 1 != 0,
                )?;
                if class == 1 {
                    if region.untrusted {
                        kernel_loads.insert(pc);
                    }
                    state.regs[i.dst] = Value::numeric(
                        Number::loaded(width, i.code & 0xe0 == 0x80),
                        steps << 4,
                    );
                } else if class == 3
                    && read(&state.regs, i.src)?.scalar().is_none()
                    && !profile.privileged
                {
                    return Err(reject(pc, "pointer leakage into memory"));
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if let Value::Kernel(pointer) = base {
                if !profile.privileged {
                    return Err(reject(pc, "kernel pointer access capability"));
                }
                match access.gpl_compatible {
                    Some(true) => {}
                    Some(false) => {
                        return Err(reject(
                            pc,
                            "kernel pointer access license",
                        ));
                    }
                    None => {
                        return Err(unsupported(
                            pc,
                            "kernel pointer access license",
                        ));
                    }
                }
                if pointer.nullable || pointer.variable.exact() != Some(0) {
                    return Err(reject(pc, "kernel pointer access kind"));
                }
                let offset =
                    pointer.offset.checked_add(i64::from(i.off)).ok_or_else(
                        || reject(pc, "kernel pointer offset overflow"),
                    )?;
                if profile.flags & 1 != 0
                    && offset.rem_euclid(width.to_i64()) != 0
                {
                    return Err(reject(pc, "strict kernel pointer alignment"));
                }
                if class != 1 {
                    if class == 3 {
                        read(&state.regs, i.src)?;
                    }
                    tracing::write(
                        pc,
                        pointer,
                        offset,
                        width,
                        Inputs {
                            profile,
                            access,
                            maps: maps.unwrap_or_default(),
                            btf,
                            kernel,
                        },
                        expected_attach_type,
                    )?;
                    state.pc = next;
                    pending.push((state, parent));
                    continue;
                }
                kernel_loads.insert(pc);
                let catalog = pointer.owner.catalog(
                    pc,
                    maps.unwrap_or_default(),
                    kernel,
                )?;
                state.regs[i.dst] = match catalog
                    .access(pointer.target, offset, width)
                    .map_err(|error| btf::type_error(pc, error))?
                {
                    kernel_types::Access::Scalar => Value::numeric(
                        Number::loaded(width, i.code & 0xe0 == 0x80),
                        steps << 4,
                    ),
                    kernel_types::Access::UntrustedMemory => Value::Memory(
                        memory::Region::untrusted_pointer(steps << 4),
                    ),
                    kernel_types::Access::Pointer {
                        target,
                        address_space,
                        untrusted,
                        stable_nonnull,
                        stable_nullable,
                        rcu_nonnull,
                        rcu_nullable,
                    } => {
                        let trusted_source = !pointer.untrusted
                            && (pointer.trusted == Some(true)
                                || pointer.reference.is_some()
                                || pointer.rcu);
                        let trusted = trusted_source
                            && (stable_nonnull || stable_nullable);
                        let rcu = trusted_source
                            && !trusted
                            && state.rcu_active(profile)
                            && (rcu_nonnull || rcu_nullable);
                        let untrusted = untrusted
                            || pointer.untrusted
                            || trusted_source
                                && !stable_nonnull
                                && !stable_nullable
                                && !state.rcu_active(profile);
                        if !untrusted && address_space == 1 {
                            Value::User(target)
                        } else if !untrusted && address_space == 2 {
                            Value::PerCpu(target)
                        } else {
                            Value::Kernel(KernelPointer {
                                target,
                                offset: 0,
                                variable: Number::constant(0),
                                nullable: trusted && stable_nullable
                                    || rcu && !rcu_nonnull && rcu_nullable,
                                identity: steps << 4,
                                borrowed: (stable_nonnull || stable_nullable)
                                    && trusted_source,
                                trusted: Some(trusted),
                                rcu,
                                untrusted,
                                reference: None,
                                null_releases: false,
                                ..pointer
                            })
                        }
                    }
                };
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if let Value::Ring(allocation) = base {
                allocation.access(
                    pc,
                    i64::from(i.off),
                    width,
                    profile.flags & 1 != 0,
                )?;
                if class == 3 {
                    let source = read(&state.regs, i.src)?;
                    if !profile.privileged && source.scalar().is_none() {
                        return Err(reject(pc, "pointer store to ring memory"));
                    }
                }
                if class == 1 {
                    state.regs[i.dst] = Value::numeric(
                        Number::loaded(width, i.code & 0xe0 == 0x80),
                        steps << 4,
                    );
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if let Some((map, fixed, offset)) = base.map_address() {
                let map_index = map;
                let fixed = fixed
                    .checked_add(i64::from(i.off))
                    .ok_or_else(|| reject(pc, "map offset overflow"))?;
                let map = &maps.unwrap()[map];
                let value = if class == 3 {
                    Some(read(&state.regs, i.src)?)
                } else if class == 2 {
                    Some(Value::Scalar(Some(i64::from(i.imm).cast_unsigned())))
                } else {
                    None
                };
                let field = map_range_access(
                    pc,
                    (map, fixed, offset),
                    width,
                    class != 1,
                    profile,
                    Some((i, value)),
                )?;
                if !profile.privileged
                    && value.is_some_and(|v| v.scalar().is_none())
                {
                    return Err(reject(pc, "pointer store to map"));
                }
                if let Some(field) = field {
                    let in_rcu = state.rcu_active(profile);
                    if let Some(value) = btf::map_pointer(
                        &mut state,
                        Inputs {
                            profile,
                            access,
                            maps: maps.unwrap_or_default(),
                            btf,
                            kernel,
                        },
                        map_index,
                        field,
                        value,
                        steps << 4,
                        in_rcu,
                    )? {
                        state.regs[i.dst] = value;
                    }
                    state.pc = next;
                    pending.push((state, parent));
                    continue;
                }
                if class == 1 {
                    // Shared values change between instructions, including
                    // accesses through aliases. Every mutable read is fresh.
                    state.regs[i.dst] = if map.map_type == 34 {
                        if width != 8 {
                            return Err(reject(
                                pc,
                                "instruction table load width",
                            ));
                        }
                        Value::InstructionAddress {
                            map: map_index,
                            offset: offset.displaced(fixed),
                        }
                    } else if map.map_type != 2
                        || map.max_entries != 1
                        || map.flags & (1 << 7) == 0
                        || map.frozen == Some(false)
                        || offset.exact().is_none()
                    {
                        Value::numeric(
                            Number::loaded(width, i.code & 0xe0 == 0x80),
                            steps << 4,
                        )
                    } else if map.frozen == Some(true) {
                        let offset =
                            offset.displaced(fixed).exact().unwrap().to_usize();
                        let bytes = map
                            .contents
                            .as_ref()
                            .filter(|v| v.len() == map.value_size.to_usize())
                            .ok_or_else(|| {
                                unsupported(pc, "frozen map value bytes")
                            })?;
                        let mut value = bytes[offset..offset + width]
                            .iter()
                            .enumerate()
                            .fold(0u64, |v, (index, &b)| {
                                v | (u64::from(b) << (index * 8))
                            });
                        if i.code & 0xe0 == 0x80 {
                            value = match width {
                                1 => i64::from(
                                    value
                                        .low_half()
                                        .low_half()
                                        .low_half()
                                        .cast_signed(),
                                )
                                .cast_unsigned(),
                                2 => i64::from(
                                    value.low_half().low_half().cast_signed(),
                                )
                                .cast_unsigned(),
                                _ => i64::from(value.low_half().cast_signed())
                                    .cast_unsigned(),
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
            if let Some((index, _)) = base.map_handle() {
                if !profile.privileged || class != 1 || i.off < 0 {
                    return Err(reject(pc, "map object access policy"));
                }
                let map = maps
                    .and_then(|maps| maps.get(index))
                    .ok_or_else(|| reject(pc, "map object descriptor"))?;
                let kernel = kernel
                    .ok_or_else(|| unsupported(pc, "map object BTF catalog"))?;
                let target = kernel
                    .map_object_types
                    .iter()
                    .find(|(kind, _)| *kind == map.map_type)
                    .map(|(_, target)| *target)
                    .ok_or_else(|| unsupported(pc, "map object BTF type"))?;
                state.regs[i.dst] = match kernel
                    .types
                    .access(target, i64::from(i.off), width)
                    .map_err(|error| btf::type_error(pc, error))?
                {
                    kernel_types::Access::Scalar => Value::numeric(
                        Number::loaded(width, i.code & 0xe0 == 0x80),
                        steps << 4,
                    ),
                    kernel_types::Access::UntrustedMemory => Value::Memory(
                        memory::Region::untrusted_pointer(steps << 4),
                    ),
                    kernel_types::Access::Pointer {
                        target,
                        address_space: 1,
                        ..
                    } => Value::User(target),
                    kernel_types::Access::Pointer {
                        target,
                        address_space: 2,
                        ..
                    } => Value::PerCpu(target),
                    kernel_types::Access::Pointer {
                        target, untrusted, ..
                    } => Value::Kernel(KernelPointer {
                        owner: KernelOwner::Program,
                        target,
                        offset: 0,
                        variable: Number::constant(0),
                        nullable: false,
                        borrowed: false,
                        trusted: Some(false),
                        untrusted,
                        rcu: false,
                        reference: None,
                        null_releases: false,
                        identity: steps << 4,
                    }),
                };
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if matches!(
                base,
                Value::Context(_)
                    | Value::ContextRange { .. }
                    | Value::Packet { .. }
                    | Value::PacketVariable { .. }
                    | Value::PacketEnd
                    | Value::Socket { .. }
            ) {
                let value = if class == 3 {
                    Some(read(&state.regs, i.src)?)
                } else if class == 2 {
                    Some(Value::Scalar(Some(i64::from(i.imm).cast_unsigned())))
                } else {
                    None
                };
                let loaded = if matches!(profile.program_type, 26 | 27 | 29)
                    && matches!(base, Value::Context(_))
                {
                    if state.modified_context && class == 1 {
                        return Err(unsupported(
                            pc,
                            "modified tracing context reload",
                        ));
                    }
                    if value.is_some() {
                        state.modified_context = true;
                    }
                    tracing::context(
                        pc,
                        base,
                        (i, width, value),
                        Inputs {
                            profile,
                            access,
                            maps: maps.unwrap_or_default(),
                            btf,
                            kernel,
                        },
                        attach_type,
                        steps << 4,
                        &state.context_references,
                    )?
                } else {
                    context_access(
                        &mut state,
                        base,
                        (i, width, value),
                        Inputs {
                            profile,
                            access,
                            maps: maps.unwrap_or_default(),
                            btf,
                            kernel,
                        },
                        attach_type,
                        abi,
                    )?
                };
                if class == 1 {
                    if let Value::Context(offset) = base {
                        let start = i64::from(offset) + i64::from(i.off);
                        context_reads.insert((start, width as u32));
                    }
                    if matches!(
                        profile.program_type,
                        2 | 5 | 7 | 17 | 24 | 26 | 29
                    ) && matches!(base, Value::Context(_))
                    {
                        tracepoint_context_loads.insert(pc);
                    }
                    if let Value::Kernel(pointer) = loaded
                        && pointer.reference.is_some_and(|reference| {
                            !state.references.contains(&reference)
                        })
                    {
                        return Err(reject(pc, "released context reference"));
                    }
                    state.regs[i.dst] = match loaded {
                        Value::Scalar(None) => Value::numeric(
                            Number::loaded(width, i.code & 0xe0 == 0x80),
                            steps << 4,
                        ),
                        Value::Socket {
                            nullable,
                            common,
                            tcp,
                            xdp,
                            reference,
                            null_releases,
                            ..
                        } => Value::Socket {
                            identity: steps,
                            nullable,
                            common,
                            tcp,
                            xdp,
                            reference,
                            null_releases,
                        },
                        value => value,
                    };
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if let Value::StackRange {
                frame,
                fixed,
                offset,
            } = base
            {
                let stored = match class {
                    3 => Some(read(&state.regs, i.src)?),
                    2 => Some(Value::Scalar(Some(
                        i64::from(i.imm).cast_unsigned(),
                    ))),
                    _ => None,
                };
                let loaded = stack_range_access(
                    &mut state,
                    frame,
                    fixed,
                    offset,
                    (i, width, stored),
                    &mut stack_depths,
                    steps << 4,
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
                        .checked_add(i64::from(i.off))
                        .ok_or_else(|| reject(pc, "stack offset overflow"))?,
                ),
                Value::Context(_) => {
                    return Err(unsupported(
                        pc,
                        "program-specific context access",
                    ));
                }
                Value::Scalar(_) | Value::Bounded { .. } => {
                    return Err(reject(pc, "scalar memory address"));
                }
                _ => return Err(reject(pc, "memory base register")),
            };
            if offset < -512 || offset > -width.to_i64() {
                return Err(reject(pc, "stack access bounds"));
            }
            let start = (512 + offset).to_usize();
            let end = start + width;
            if !start.is_multiple_of(width) {
                return Err(reject(pc, "strict memory alignment"));
            }
            let current_frame = state.frames.len() - 1;
            if class != 1 {
                dynptr::overwrite(
                    &mut state,
                    frame_index,
                    start,
                    end,
                    profile.privileged,
                )?;
            }
            let frame = state
                .frames
                .get_mut(frame_index)
                .ok_or_else(|| reject(pc, "expired stack frame"))?;
            stack_depths[frame.function] =
                stack_depths[frame.function].max((-offset).to_usize());
            frame.allocated_stack =
                frame.allocated_stack.max((-offset).to_usize()).div_ceil(8) * 8;
            if class == 1 {
                if frame.stack[start..end]
                    .iter()
                    .any(|&byte| byte >= irq::SLOT)
                {
                    return Err(reject(pc, "opaque stack scalar read"));
                }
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
                    let signed = i.code & 0xe0 == 0x80;
                    let slot = start & !7;
                    let spilled = frame.scalar_slots.get(&slot).and_then(
                        |&(size, value)| {
                            if (start == slot && width <= size)
                                || (end <= slot + size
                                    && value == Value::Scalar(Some(0)))
                            {
                                Some(value)
                            } else {
                                None
                            }
                        },
                    );
                    state.regs[i.dst] = if let Some(value) = spilled {
                        let number = value.number().unwrap();
                        let resized = number.resized(width, signed);
                        if number == resized {
                            value
                        } else {
                            Value::numeric(resized, steps << 4)
                        }
                    } else if frame.zero_bytes[start..end]
                        .iter()
                        .all(|&byte| byte)
                    {
                        Value::Scalar(Some(0))
                    } else {
                        Value::numeric(
                            Number::loaded(width, signed),
                            steps << 4,
                        )
                    };
                }
            } else {
                let value = if class == 3 {
                    let value = state.regs[i.src];
                    if value == Value::Unset {
                        return Err(reject(pc, "uninitialized register"));
                    }
                    value
                } else {
                    Value::Scalar(Some(i64::from(i.imm).cast_unsigned()))
                };
                if frame_index != current_frame
                    && value.stack_address().is_some()
                {
                    return Err(reject(
                        pc,
                        "stack pointer spill into caller frame",
                    ));
                }
                if value.scalar().is_none()
                    && (width != 8 || !start.is_multiple_of(8))
                {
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
                frame
                    .scalar_slots
                    .retain(|&p, _| p >= end || p + 8 <= start);
                frame.zero_bytes[start..end].fill(false);
                if profile.bpf_capable && start.is_multiple_of(8) {
                    if let Some(number) = value.number() {
                        let resized = number.resized(width, false);
                        frame.scalar_slots.insert(
                            start,
                            (
                                width,
                                if number == resized {
                                    value
                                } else {
                                    Value::numeric(resized, (steps << 4) | 1)
                                },
                            ),
                        );
                    }
                } else if value == Value::Scalar(Some(0)) {
                    frame.zero_bytes[start..end].fill(true);
                }
                for index in 0..width {
                    frame.stack[start + index] = match value {
                        Value::Scalar(Some(v)) => {
                            (v >> (index * 8)).low_half().low_half() & 255
                        }
                        _ => 256,
                    };
                }
                if width == 8
                    && (profile.bpf_capable || value.number().is_none())
                {
                    frame.spills.insert(start, value);
                }
            }
        } else if i.code == 0x95 {
            if state.frames.len() > 1 {
                if state.frames.last().unwrap().callback.is_some() {
                    callback::leave(&mut state)?;
                    pending.push((state, parent));
                    continue;
                }
                if state.regs[0].stack_address().is_some() {
                    return Err(reject(pc, "stack pointer returned to caller"));
                }
                let callee = state.frames.pop().unwrap();
                if callee.tree_callback {
                    if state.regs[0].number().is_none_or(|number| number.hi > 1)
                    {
                        return Err(reject(
                            pc,
                            "tree comparison callback return range",
                        ));
                    }
                    state.regs[0] =
                        Value::numeric(Number::unknown().narrow(), steps << 4);
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[6..10].copy_from_slice(&callee.saved);
                state.regs[10] = Value::Stack {
                    frame: state.frames.len() - 1,
                    offset: 0,
                };
                next = callee.return_pc;
            } else {
                if !state.locks.is_empty() {
                    return Err(reject(pc, "unreleased spin lock"));
                }
                if !state.irq.is_empty() {
                    return Err(reject(pc, "unreleased IRQ state"));
                }
                if state.rcu_depth != 0 {
                    return Err(reject(pc, "unreleased RCU read region"));
                }
                if state.preempt_depth != 0 {
                    return Err(reject(pc, "unreleased preemption region"));
                }
                let returned_reference = if profile.program_type == 27
                    && state.frames[0].function == 0
                    && !state.frames[0].callback_entry
                {
                    if let Value::Kernel(pointer) = state.regs[0] {
                        pointer.reference
                    } else {
                        None
                    }
                } else {
                    None
                };
                if state
                    .references
                    .iter()
                    .any(|reference| Some(*reference) != returned_reference)
                {
                    return Err(reject(pc, "unreleased owned reference"));
                }
                if state.frames[0].callback_entry {
                    let returned =
                        read(&state.regs, 0)?.number().ok_or_else(|| {
                            reject(pc, "asynchronous callback scalar return")
                        })?;
                    let (minimum, maximum) = returned.signed_bounds();
                    if match state.frames[0].asynchronous {
                        Some(Asynchronous::TaskWork) => {
                            minimum < i64::from(i32::MIN)
                                || maximum > i64::from(i32::MAX)
                        }
                        _ => returned.exact() != Some(0),
                    } {
                        return Err(reject(
                            pc,
                            "asynchronous callback return range",
                        ));
                    }
                }
                if state.frames[0].function != 0
                    && exception_entry != Some(starts[state.frames[0].function])
                {
                    if read(&state.regs, 0)?.scalar().is_none() {
                        return Err(reject(
                            pc,
                            "global function scalar return",
                        ));
                    }
                    completed += 1;
                    continue;
                }
                program_return(
                    pc,
                    state.regs[0],
                    profile,
                    attach_type,
                    kernel,
                )?;
                completed += 1;
                continue;
            }
        } else if (class == 5 || class == 6) && op != 0x80 {
            if i.code == 0x0d {
                let Value::InstructionAddress { map, offset } =
                    read(&state.regs, i.dst)?
                else {
                    return Err(reject(pc, "indirect jump pointer kind"));
                };
                let table = &instruction_tables[&map];
                if offset.hi / 8 >= table.len().to_u64() {
                    return Err(reject(pc, "indirect jump table bounds"));
                }
                let start = starts[function_at(pc)];
                let end = starts.get(function_at(pc) + 1).copied().unwrap_or(n);
                let destinations = table
                    [offset.lo.to_usize() / 8..=offset.hi.to_usize() / 8]
                    .iter()
                    .copied()
                    .collect::<BTreeSet<_>>();
                for destination in destinations {
                    if destination < start || destination >= end {
                        return Err(reject(
                            pc,
                            "indirect jump crosses function boundary",
                        ));
                    }
                    let mut branch = state.clone();
                    branch.pc = destination;
                    pending.push((branch, parent));
                }
                continue;
            }
            let destination = target(
                pc,
                if i.code == 0x06 {
                    i64::from(i.imm)
                } else {
                    i64::from(i.off)
                },
                n,
            )?;
            if i.code == 0xe5 {
                let mut branch = state.clone();
                branch.pc = destination;
                state.pc = next;
                state.may_goto_depth += 1;
                pending.push((state, parent));
                pending.push((branch, parent));
                continue;
            } else if op == 0 {
                next = destination;
            } else {
                let a = read(&state.regs, i.dst)?;
                let b = if reg {
                    read(&state.regs, i.src)?
                } else {
                    Value::Scalar(Some(i64::from(i.imm).cast_unsigned()))
                };
                if let (Some(na), Some(nb)) = (a.number(), b.number()) {
                    let before = pending.len();
                    let same = reg
                        && (i.dst == i.src
                            || matches!((a,b),
                        (Value::Bounded { identity:x, offset: ox, .. }, Value::Bounded { identity:y, offset: oy, .. }) if x != usize::MAX && x == y && ox == oy));
                    for taken in [true, false] {
                        if same && op != 0x40 && compare(0, 0, i) != taken {
                            continue;
                        }
                        let narrowed = if same && op == 0x40 {
                            let neq = Instruction {
                                code: (i.code & 7) | 0x50,
                                ..i
                            };
                            Number::branch(na, Number::constant(0), neq, taken)
                                .map(|(value, _)| (value, value))
                        } else {
                            Number::branch(na, nb, i, taken)
                        };
                        if let Some((left, right)) = narrowed {
                            let mut branch = state.clone();
                            if !refine_number(
                                &mut branch,
                                i.dst,
                                left,
                                (steps << 4) + i.dst + 1,
                            ) {
                                continue;
                            }
                            if reg
                                && !refine_number(
                                    &mut branch,
                                    i.src,
                                    right,
                                    (steps << 4) + i.src + 1,
                                )
                            {
                                continue;
                            }
                            branch.pc = if taken { destination } else { next };
                            pending.push((branch, parent));
                        }
                    }
                    if pending.len() == before + 2 {
                        let first = &pending[before].0;
                        let last = &pending[before + 1].0;
                        let contains = |register: usize| {
                            first.regs[register]
                                .number()
                                .zip(last.regs[register].number())
                                .is_some_and(|(a, b)| a.contains(b))
                        };
                        let distinct = first.regs[i.dst].number()
                            != last.regs[i.dst].number()
                            || reg
                                && first.regs[i.src].number()
                                    != last.regs[i.src].number();
                        // Finish the broader continuation first so a later
                        // narrower path reuses its completed joins. Both
                        // paths remain queued and undergo the same rules.
                        if distinct
                            && contains(i.dst)
                            && (!reg || contains(i.src))
                        {
                            pending.swap(before, before + 1);
                        }
                    }
                    continue;
                }
                let condition = match (a, b) {
                    _ if packet_condition(a, b, i).is_some() => {
                        packet_condition(a, b, i)
                    }
                    (Value::Scalar(Some(a)), Value::Scalar(Some(b))) => {
                        Some(compare(a, b, i))
                    }
                    (Value::Scalar(_), Value::Scalar(_))
                        if reg && i.dst == i.src && op != 0x40 =>
                    {
                        Some(compare(0, 0, i))
                    }
                    (Value::Scalar(_), Value::Scalar(_)) => None,
                    (Value::Kernel(pointer), Value::Scalar(Some(0)))
                        if class == 5
                            && matches!(op, 0x10 | 0x50)
                            && !pointer.nullable
                            && !pointer.untrusted
                            && (pointer.trusted == Some(true)
                                || pointer.reference.is_some()) =>
                    {
                        Some(op == 0x50)
                    }
                    (
                        nullable @ (Value::MapElementOrNull { .. }
                        | Value::Buffer(memory::Buffer {
                            nullable: true,
                            ..
                        })
                        | Value::Kernel(KernelPointer {
                            nullable: true,
                            ..
                        })
                        | Value::Ring(Allocation {
                            nullable: true,
                            ..
                        })
                        | Value::Memory(memory::Region {
                            bounds: Allocation { nullable: true, .. },
                            ..
                        })
                        | Value::Socket { nullable: true, .. }),
                        Value::Scalar(Some(0)),
                    ) if class == 5 && !reg && matches!(op, 0x10 | 0x50) => {
                        let nonnull = match nullable {
                            Value::Buffer(mut buffer) => {
                                buffer.nullable = false;
                                Value::Buffer(buffer)
                            }
                            Value::Memory(mut region) => {
                                region.bounds.nullable = false;
                                Value::Memory(region)
                            }
                            Value::Kernel(pointer) => {
                                Value::Kernel(KernelPointer {
                                    nullable: false,
                                    ..pointer
                                })
                            }
                            Value::Ring(allocation) => {
                                Value::Ring(Allocation {
                                    nullable: false,
                                    ..allocation
                                })
                            }
                            Value::MapElementOrNull { map, identity } => {
                                map_nonnull(
                                    pc,
                                    map,
                                    identity,
                                    maps.unwrap_or_default(),
                                )?
                            }
                            Value::Socket {
                                identity,
                                common,
                                tcp,
                                xdp,
                                reference,
                                null_releases,
                                ..
                            } => Value::Socket {
                                identity,
                                nullable: false,
                                common,
                                tcp,
                                xdp,
                                reference,
                                null_releases,
                            },
                            _ => unreachable!(),
                        };
                        let mut branch = state.clone();
                        refine_nullness(
                            &mut branch,
                            nullable,
                            nonnull,
                            op == 0x10,
                        );
                        refine_nullness(
                            &mut state,
                            nullable,
                            nonnull,
                            op == 0x50,
                        );
                        branch.pc = destination;
                        pending.push((branch, parent));
                        state.pc = next;
                        pending.push((state, parent));
                        continue;
                    }
                    (
                        Value::MapElement { .. }
                        | Value::MapRange { .. }
                        | Value::Map(_)
                        | Value::InnerMap { .. }
                        | Value::PerCpu(_)
                        | Value::Buffer(memory::Buffer {
                            nullable: false, ..
                        })
                        | Value::Ring(Allocation {
                            nullable: false, ..
                        })
                        | Value::Memory(memory::Region {
                            bounds:
                                Allocation {
                                    nullable: false, ..
                                },
                            ..
                        })
                        | Value::Socket {
                            nullable: false, ..
                        },
                        Value::Scalar(Some(0)),
                    ) if class == 5 && matches!(op, 0x10 | 0x50) => {
                        Some(op == 0x50)
                    }
                    (
                        left @ Value::Socket {
                            nullable: a_null, ..
                        },
                        right @ Value::Socket {
                            nullable: b_null, ..
                        },
                    ) if class == 5 && reg && matches!(op, 0x10 | 0x50) => {
                        if !profile.privileged {
                            return Err(reject(
                                pc,
                                "pointer comparison permission",
                            ));
                        }
                        for taken in [true, false] {
                            let equal = taken == (op == 0x10);
                            if left == right && !equal {
                                continue;
                            }
                            let mut branch = state.clone();
                            if equal && a_null != b_null {
                                let nullable =
                                    if a_null { left } else { right };
                                let Value::Socket {
                                    identity,
                                    common,
                                    tcp,
                                    xdp,
                                    reference,
                                    null_releases,
                                    ..
                                } = nullable
                                else {
                                    unreachable!()
                                };
                                refine_nullness(
                                    &mut branch,
                                    nullable,
                                    Value::Socket {
                                        identity,
                                        common,
                                        tcp,
                                        xdp,
                                        reference,
                                        null_releases,
                                        nullable: false,
                                    },
                                    false,
                                );
                            }
                            branch.pc = if taken { destination } else { next };
                            pending.push((branch, parent));
                        }
                        continue;
                    }
                    _ => {
                        let mut branch = state.clone();
                        if !packet_comparison(&mut state, &mut branch, a, b, i)
                            && !profile.privileged
                        {
                            return Err(reject(
                                pc,
                                "pointer comparison permission",
                            ));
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
            if !state.locks.is_empty() {
                if i.src == 0 && i.imm != 94 {
                    return Err(reject(
                        pc,
                        "helper call with active spin lock",
                    ));
                }
                if i.src == 2 && !kfunc::critical_section_call(pc, i, kernel)? {
                    return Err(reject(
                        pc,
                        "kernel function with active spin lock",
                    ));
                }
            }
            if i.src == 0 && matches!(i.imm, 93 | 94) {
                if state.frames.iter().any(|frame| frame.tree_callback) {
                    return Err(reject(
                        pc,
                        "spin lock transition in tree comparison callback",
                    ));
                }
                if !profile.bpf_capable {
                    return Err(reject(pc, "spin lock loading capability"));
                }
                let pointer = read(&state.regs, 1)?;
                let lock = irq::lock_pointer(
                    &state,
                    pointer,
                    maps.unwrap_or(&[]),
                    irq::LockKind::Spin,
                )?;
                if i.imm == 93 {
                    if state
                        .locks
                        .iter()
                        .any(|lock| lock.kind == irq::LockKind::Spin)
                    {
                        return Err(reject(pc, "nested spin lock"));
                    }
                    state.locks.push(lock);
                } else {
                    if state.locks.last() != Some(&lock) {
                        return Err(reject(pc, "spin unlock object identity"));
                    }
                    state.locks.pop();
                    object::expire_borrows(&mut state, profile.privileged);
                }
                state.regs[0..6].fill(Value::Unset);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 169..=172) {
                if !profile.bpf_capable {
                    return Err(reject(pc, "timer helper loading capability"));
                }
                match access.gpl_compatible {
                    Some(true) => {}
                    Some(false) => {
                        return Err(reject(pc, "timer helper license"));
                    }
                    None => {
                        return Err(unsupported(pc, "timer helper license"));
                    }
                }
                match access.timers {
                    Some(true) => {}
                    Some(false) => {
                        return Err(reject(pc, "timer kernel configuration"));
                    }
                    None => {
                        return Err(unsupported(
                            pc,
                            "timer kernel configuration",
                        ));
                    }
                }
                let Some((map, fixed, offset)) =
                    read(&state.regs, 1)?.map_address()
                else {
                    return Err(reject(pc, "timer map value argument"));
                };
                let info = &maps.unwrap()[map];
                let owner = state.map_owner(read(&state.regs, 1)?);
                if info.fd < 0 && owner.is_none() {
                    return Err(unsupported(
                        pc,
                        "inner map timer object identity",
                    ));
                }
                let address = offset
                    .displaced(fixed)
                    .exact()
                    .ok_or_else(|| reject(pc, "timer variable offset"))?;
                if btf::timer_offset(info)? != Some(address) {
                    return Err(reject(pc, "timer field offset"));
                }
                if i.imm == 169
                    && !state
                        .same_map(read(&state.regs, 2)?, read(&state.regs, 1)?)
                {
                    return Err(reject(pc, "timer map object identity"));
                }
                for register in match i.imm {
                    169 => &[3][..],
                    171 => &[2, 3][..],
                    _ => &[][..],
                } {
                    if read(&state.regs, *register)?.scalar().is_none()
                        && !profile.privileged
                    {
                        return Err(reject(pc, "timer scalar argument"));
                    }
                }
                if i.imm == 170 {
                    let Value::Function(entry) = read(&state.regs, 2)? else {
                        return Err(reject(pc, "timer callback function"));
                    };
                    if async_callbacks.insert((entry, map, Asynchronous::Timer))
                    {
                        let function = starts
                            .binary_search(&entry)
                            .map_err(|_| reject(pc, "timer callback entry"))?;
                        let callee = AsyncCallback {
                            entry,
                            map,
                            owner,
                            kind: Asynchronous::Timer,
                        }
                        .state(&state, info, function, steps);
                        pending.push((callee, None));
                    }
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::numeric(Number::unknown(), steps << 4);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && !(1..=211).contains(&i.imm) {
                return Err(reject(pc, "helper outside Linux UAPI namespace"));
            }
            if i.src == 0 && i.imm == 12 {
                if read(&state.regs, 1)? != Value::Context(0) {
                    return Err(reject(pc, "tail call context argument"));
                }
                let Value::Map(map) = read(&state.regs, 2)? else {
                    return Err(reject(pc, "tail call program array argument"));
                };
                if maps.unwrap()[map].map_type != 3 {
                    return Err(reject(pc, "tail call map kind"));
                }
                if let Some(previous) = tail_maps[pc] {
                    if previous != map {
                        match (
                            maps.unwrap()[previous].bypass_spec_v1,
                            maps.unwrap()[map].bypass_spec_v1,
                        ) {
                            (Some(true), Some(true)) => {}
                            (Some(false), _) | (_, Some(false)) => {
                                return Err(reject(
                                    pc,
                                    "tail call speculative map identity",
                                ));
                            }
                            _ => {
                                return Err(unsupported(
                                    pc,
                                    "tail call map speculation policy",
                                ));
                            }
                        }
                    }
                } else {
                    tail_maps[pc] = Some(map);
                }
                if read(&state.regs, 3)?.number().is_none()
                    && !profile.privileged
                {
                    return Err(reject(pc, "tail call index pointer"));
                }
                if !state.references.is_empty() {
                    return Err(reject(pc, "tail call owned reference"));
                }
                if state.irq_disabled() {
                    return Err(reject(pc, "tail call with active IRQ state"));
                }
                if state.explicit_rcu() {
                    return Err(reject(pc, "tail call with active RCU region"));
                }
                if state.preempt_disabled() {
                    return Err(reject(
                        pc,
                        "tail call with active preemption region",
                    ));
                }
                if state.frames.iter().any(|frame| frame.callback.is_some()) {
                    return Err(unsupported(
                        pc,
                        "tail call callback return effects",
                    ));
                }
                if starts.len() > 1
                    && matches!(stack_mode, StackMode::Interpreter)
                {
                    return Err(reject(pc, "interpreter subprogram tail call"));
                }
                if state.frames.len() > 1 {
                    let mut returned = state.clone();
                    let callee = returned.frames.pop().unwrap();
                    returned.regs[6..10].copy_from_slice(&callee.saved);
                    returned.regs[10] = Value::Stack {
                        frame: returned.frames.len() - 1,
                        offset: 0,
                    };
                    memory::invalidate_packet(&mut returned, profile, steps);
                    returned.pc = callee.return_pc;
                    pending.push((returned, parent));
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::numeric(Number::unknown(), steps << 4);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 44 | 54 | 65) {
                memory::xdp_adjust(&mut state, profile, steps)?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 18 | 19) {
                memory::vlan(&mut state, i.imm, profile, steps)?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 23 {
                memory::redirect(&mut state, profile, steps)?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 51 {
                memory::redirect_map(
                    &mut state,
                    profile,
                    maps.unwrap_or(&[]),
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 9 | 26 | 28 | 68 | 105 | 106) {
                match i.imm {
                    9 | 26 | 68 => memory::skb_bytes(
                        &mut state,
                        i.imm,
                        profile,
                        maps.unwrap_or(&[]),
                        &mut stack_depths,
                        steps,
                    )?,
                    28 => memory::checksum(
                        &mut state,
                        profile,
                        maps.unwrap_or(&[]),
                        &mut stack_depths,
                        steps,
                    )?,
                    _ => memory::parse_integer(
                        &mut state,
                        profile,
                        maps.unwrap_or(&[]),
                        &mut stack_depths,
                        steps,
                    )?,
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 25 | 111 | 121) {
                memory::event_output(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 27 {
                tracing::stack_id(
                    &mut state,
                    profile,
                    access,
                    maps.unwrap_or_default(),
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 126 | 127 | 150) {
                memory::sequence_output(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    expected_attach_type,
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 174 {
                tracing::cookie(
                    &mut state,
                    profile,
                    expected_attach_type,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 4 | 45 | 112..=115) {
                memory::probe_read(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 21 | 30 | 142..=144) {
                memory::packet_options(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 31 | 97) {
                memory::skb_control(&mut state, i.imm, profile, steps)?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 101..=104) {
                memory::sysctl(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 61..=63 | 90 | 91) {
                memory::message(&mut state, i.imm, profile, steps)?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 52 | 60 | 71 | 72) {
                memory::socket_redirect(
                    &mut state,
                    i.imm,
                    profile,
                    maps.unwrap_or_default(),
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 109 | 117 | 182) {
                if i.imm == 182 {
                    memory::string_compare(
                        &mut state,
                        Inputs {
                            profile,
                            access,
                            maps: maps.unwrap_or_default(),
                            btf,
                            kernel,
                        },
                        &mut stack_depths,
                        steps,
                    )?;
                } else {
                    memory::send_signal(&mut state, profile, access, steps)?;
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0
                && matches!(
                    i.imm,
                    6 | 10 | 11 | 32 | 34 | 38
                        ..=40 | 43 | 50 | 53 | 69 | 70 | 82 | 135 | 163 | 177
                )
            {
                match i.imm {
                    6 | 177 => memory::print(
                        &mut state,
                        i.imm,
                        profile,
                        access,
                        maps.unwrap_or_default(),
                        &mut stack_depths,
                        steps,
                    )?,
                    10 | 11 | 32 | 34 | 38..=40 | 43 | 50 | 135 => {
                        memory::skb_control(&mut state, i.imm, profile, steps)?
                    }
                    69 | 163 => memory::route(
                        &mut state,
                        i.imm,
                        profile,
                        access,
                        maps.unwrap_or_default(),
                        &mut stack_depths,
                        steps,
                    )?,
                    _ => memory::socket_map(
                        &mut state,
                        i.imm,
                        profile,
                        maps.unwrap_or_default(),
                        &mut stack_depths,
                        steps,
                    )?,
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && (130..=134).contains(&i.imm) {
                ring::call(
                    &mut state,
                    i.imm,
                    profile,
                    maps.unwrap_or(&[]),
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && (197..=203).contains(&i.imm) {
                dynptr::helper(
                    &mut state,
                    i.imm,
                    profile,
                    maps.unwrap_or_default(),
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 17 {
                if matches!(profile.program_type, 3 | 4) {
                    if read(&state.regs, 1)? != Value::Context(0) {
                        return Err(reject(pc, "helper context argument"));
                    }
                } else if !profile.bpf_capable {
                    return Err(reject(pc, "helper requires BPF capability"));
                }
            }
            if i.src == 0 && matches!(i.imm, 164 | 180 | 181 | 209) {
                if i.imm == 181 {
                    let resolved = match (state.regs[2], state.regs[4]) {
                        (Value::Function(entry), Value::Scalar(Some(0))) => {
                            Some(entry)
                        }
                        _ => None,
                    };
                    loop_sites
                        .entry(pc)
                        .and_modify(|entry| {
                            if *entry != resolved {
                                *entry = None;
                            }
                        })
                        .or_insert(resolved);
                }
                if let Some(callee) = callback::enter(
                    &state,
                    i.imm,
                    profile,
                    &starts,
                    maps.unwrap_or_default(),
                    kernel,
                    steps,
                )? {
                    let mut key = state.clone();
                    key.frames.last_mut().unwrap().callback_depth = 0;
                    // Retain the helper's inputs and all caller memory in
                    // the callback fixed-point key.
                    key.regs[0] = Value::Unset;
                    if i.imm != 180 {
                        key.regs[5] = Value::Unset;
                    }
                    let context = state.regs[if i.imm == 180 { 4 } else { 3 }];
                    if context == Value::Scalar(Some(0))
                        && !packet_mutations.iter().any(|&changed| changed)
                    {
                        callback::private_scalars(&mut key);
                    }
                    let key = canonical_state(key, 0x7ff, false);
                    if callbacks.insert(key) {
                        let from = state.frames.last().unwrap().function;
                        let to = callee.frames.last().unwrap().function;
                        if !calls[from].contains(&to) {
                            calls[from].push(to);
                        }
                        pending.push((callee, parent));
                    }
                }
                state.frames.last_mut().unwrap().callback_depth = 0;
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::numeric(Number::unknown(), steps << 4);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 118 && !profile.bpf_capable {
                return Err(reject(pc, "clock helper requires BPF capability"));
            }
            if i.src == 0
                && i.imm == 160
                && !matches!(
                    profile.program_type,
                    1 | 3 | 4 | 6 | 8..=16 | 18 | 19 | 21 | 22 | 30
                )
            {
                return Err(reject(pc, "coarse clock helper program type"));
            }
            if i.src == 0 && matches!(i.imm, 35 | 158 | 175) {
                if !profile.privileged {
                    return Err(reject(
                        pc,
                        "task helper requires performance capability",
                    ));
                }
                match access.gpl_compatible {
                    Some(true) => {}
                    Some(false) => {
                        return Err(reject(pc, "task helper license"));
                    }
                    None => return Err(unsupported(pc, "task helper license")),
                }
                if i.imm == 35 {
                    state.regs[1..6].fill(Value::Unset);
                    state.regs[0] =
                        Value::numeric(Number::unknown(), steps << 4);
                    state.pc = next;
                    pending.push((state, parent));
                    continue;
                }
                if i.imm == 175 {
                    if !profile.bpf_capable {
                        return Err(reject(
                            pc,
                            "task register helper capability",
                        ));
                    }
                    match access.user_read {
                        Some(true) => {}
                        Some(false) => {
                            return Err(reject(
                                pc,
                                "task register helper availability",
                            ));
                        }
                        None => {
                            return Err(unsupported(
                                pc,
                                "task register helper availability",
                            ));
                        }
                    }
                    memory::object_argument(
                        &state,
                        1,
                        b"task_struct",
                        maps.unwrap_or_default(),
                        kernel,
                    )?;
                }
                let types = kernel
                    .ok_or_else(|| {
                        unsupported(pc, "task helper kernel metadata")
                    })?
                    .types;
                let target = types
                    .resolve_struct(if i.imm == 175 {
                        b"pt_regs"
                    } else {
                        b"task_struct"
                    })
                    .map_err(|error| btf::type_error(pc, error))?;
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::Kernel(KernelPointer {
                    owner: KernelOwner::Program,
                    target,
                    offset: 0,
                    variable: Number::constant(0),
                    nullable: false,
                    borrowed: true,
                    trusted: Some(i.imm == 158),
                    untrusted: false,
                    rcu: false,
                    reference: None,
                    null_releases: false,
                    identity: steps << 4,
                });
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 67 {
                memory::stack_trace(
                    &mut state,
                    profile,
                    access,
                    maps.unwrap_or(&[]),
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 127 | 147) {
                memory::tracing_buffer(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    attach_type,
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 141 | 148 | 191) {
                if i.imm == 141 {
                    memory::task_stack(
                        &mut state,
                        profile,
                        maps.unwrap_or_default(),
                        kernel,
                        &mut stack_depths,
                        steps,
                    )?;
                } else {
                    memory::copy_user(
                        &mut state,
                        i.imm,
                        Inputs {
                            profile,
                            access,
                            maps: maps.unwrap_or_default(),
                            btf,
                            kernel,
                        },
                        &mut stack_depths,
                        steps,
                    )?;
                }
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 188 {
                match profile.program_type {
                    6 if state.regs[1] == Value::Context(0) => {}
                    6 => return Err(reject(pc, "XDP length helper context")),
                    26 | 29 | 31 => memory::object_argument(
                        &state,
                        1,
                        b"xdp_buff",
                        maps.unwrap_or_default(),
                        kernel,
                    )?,
                    _ => {
                        return Err(reject(
                            pc,
                            "XDP length helper program type",
                        ));
                    }
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::numeric(Number::unknown(), steps << 4);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 189 | 190) {
                memory::xdp_bytes(
                    &mut state,
                    i.imm,
                    profile,
                    maps.unwrap_or_default(),
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 173 {
                if !(profile.program_type == 2
                    || profile.program_type == 26
                        && matches!(expected_attach_type, 24..=26 | 58))
                {
                    return Err(reject(
                        pc,
                        "instruction address helper program type",
                    ));
                }
                match access.gpl_compatible {
                    Some(true) => {}
                    Some(false) => {
                        return Err(reject(
                            pc,
                            "instruction address helper license",
                        ));
                    }
                    None => {
                        return Err(unsupported(
                            pc,
                            "instruction address helper license",
                        ));
                    }
                }
                if read(&state.regs, 1)? != Value::Context(0) {
                    return Err(reject(
                        pc,
                        "instruction address context argument",
                    ));
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::numeric(Number::unknown(), steps << 4);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 95 | 96 | 98) {
                let allowed = matches!(profile.program_type, 3 | 4 | 8)
                    || i.imm == 96 && profile.program_type == 13;
                if !allowed {
                    return Err(reject(pc, "socket conversion program type"));
                }
                let Value::Socket {
                    nullable: false,
                    reference,
                    ..
                } = read(&state.regs, 1)?
                else {
                    return Err(reject(pc, "socket conversion argument"));
                };
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::Socket {
                    identity: steps,
                    nullable: true,
                    common: false,
                    tcp: i.imm == 96,
                    xdp: false,
                    reference: if i.imm == 98 { None } else { reference },
                    null_releases: false,
                };
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 46 | 79 | 122) {
                if i.imm == 46 && matches!(profile.program_type, 21 | 26 | 29) {
                    memory::socket_cookie(
                        &mut state,
                        maps.unwrap_or_default(),
                        kernel,
                        steps,
                    )?;
                    state.pc = next;
                    pending.push((state, parent));
                    continue;
                }
                let allowed = match i.imm {
                    46 => matches!(
                        profile.program_type,
                        1 | 3 | 4 | 8 | 9 | 13 | 18
                    ),
                    79 => matches!(profile.program_type, 3 | 4 | 8),
                    _ => matches!(
                        profile.program_type,
                        1 | 3 | 4 | 8 | 9 | 13 | 16 | 18 | 25
                    ),
                };
                if !allowed {
                    return Err(unsupported(
                        pc,
                        "network identity helper program type",
                    ));
                }
                let argument = read(&state.regs, 1)?;
                if argument != Value::Context(0)
                    && !(i.imm == 122 && argument == Value::Scalar(Some(0)))
                {
                    return Err(reject(
                        pc,
                        "network identity context argument",
                    ));
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::numeric(Number::unknown(), steps << 4);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 124 {
                memory::socket_assign(
                    &mut state,
                    profile,
                    maps.unwrap_or_default(),
                    kernel,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 84..=86 | 99) {
                memory::socket(
                    &mut state,
                    i.imm,
                    profile,
                    maps.unwrap_or(&[]),
                    kernel,
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 136..=140 | 162 | 178 | 196) {
                memory::socket_type(
                    &mut state,
                    i.imm,
                    profile,
                    maps.unwrap_or_default(),
                    kernel,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 153 | 154 | 194) {
                if !profile.bpf_capable {
                    return Err(reject(pc, "kernel pointer helper capability"));
                }
                let pointer = read(&state.regs, 1)?;
                if matches!(i.imm, 153 | 154) {
                    memory::per_cpu(&mut state, i.imm, profile, kernel, steps)?;
                    state.pc = next;
                    pending.push((state, parent));
                    continue;
                }
                let source = read(&state.regs, 2)?;
                if let Some((map, fixed, _)) = pointer.map_address() {
                    map_access(
                        pc,
                        &maps.unwrap()[map],
                        fixed,
                        8,
                        true,
                        profile,
                    )?;
                }
                let pointer = btf::exchange(
                    &mut state,
                    maps.unwrap_or_default(),
                    pointer,
                    source,
                    steps,
                    kernel,
                    btf,
                )?;
                let reference = match source {
                    Value::Kernel(source) => source.reference,
                    Value::Memory(source) => source.reference,
                    _ => None,
                };
                if let Some(reference) = reference {
                    if !state.references.remove(&reference) {
                        return Err(reject(
                            pc,
                            "released kernel pointer reference",
                        ));
                    }
                    if state.rcu_active(profile) {
                        visit_values(&mut state, |value| {
                            if let Value::Memory(region) = value
                                && region.reference == Some(reference)
                                && let Some(local) = &mut region.local_type
                                && local.per_cpu
                            {
                                region.reference = None;
                                local.rcu = true;
                            }
                        });
                    }
                    btf::release(&mut state, reference, profile.privileged);
                }
                state.references.insert(steps);
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = pointer;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 204..=207) {
                memory::syncookie(
                    &mut state,
                    i.imm,
                    profile,
                    access,
                    maps.unwrap_or_default(),
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 100 | 110) {
                memory::socket_syncookie(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0
                && matches!(
                    i.imm,
                    5 | 7 | 8 | 14 | 15 | 17 | 118 | 125 | 160 | 208
                )
            {
                state.regs[1..6].fill(Value::Unset);
                let result = if i.imm == 8 {
                    match access.cpu_ids {
                        Some(count @ 1..=0x7fff_ffff) => {
                            Number::signed_range(0, count.cast_signed() - 1)
                        }
                        _ => Number::loaded(4, false),
                    }
                } else {
                    Number::unknown()
                };
                state.regs[0] = Value::numeric(result, steps << 4);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 80 {
                if !profile.bpf_capable {
                    return Err(reject(
                        pc,
                        "cgroup identity helper capability",
                    ));
                }
                let types = kernel
                    .ok_or_else(|| {
                        unsupported(pc, "cgroup identity kernel metadata")
                    })?
                    .types;
                if !types
                    .has_vmlinux_function(b"bpf_get_current_cgroup_id")
                    .map_err(|error| btf::type_error(pc, error))?
                {
                    return Err(unsupported(
                        pc,
                        "cgroup identity helper availability",
                    ));
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::numeric(Number::unknown(), steps << 4);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 81 {
                if !matches!(
                    profile.program_type,
                    8 | 9 | 13 | 15 | 18 | 23 | 25
                ) && !(profile.program_type == 29
                    && expected_attach_type == 43)
                {
                    return Err(reject(
                        pc,
                        "cgroup storage helper program type",
                    ));
                }
                let Value::Map(map) = read(&state.regs, 1)? else {
                    return Err(reject(pc, "cgroup storage map argument"));
                };
                if !matches!(maps.unwrap()[map].map_type, 19 | 21) {
                    return Err(reject(pc, "cgroup storage map kind"));
                }
                if read(&state.regs, 2)?.number().and_then(Number::exact)
                    != Some(0)
                {
                    return Err(reject(pc, "cgroup storage flags"));
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::MapElement {
                    map,
                    offset: 0,
                    identity: 0,
                };
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0
                && matches!(
                    i.imm,
                    107 | 108 | 145 | 146 | 156 | 157 | 210 | 211
                )
            {
                memory::local_storage(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    expected_attach_type,
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 83 | 123 | 128 | 129) {
                memory::cgroup_identity(
                    &mut state,
                    i.imm,
                    profile,
                    maps.unwrap_or_default(),
                    kernel,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 186 | 187) {
                memory::cgroup_return(
                    &mut state,
                    i.imm,
                    profile,
                    expected_attach_type,
                    kernel,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 36 {
                memory::probe_write(
                    &mut state,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 166..=168 | 179) {
                memory::syscall(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 58 {
                memory::override_return(
                    &mut state, profile, access, kernel, steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 149 | 165) {
                memory::formatted_output(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 159 | 161 | 193) {
                memory::lsm_object(
                    &mut state,
                    i.imm,
                    profile,
                    maps.unwrap_or_default(),
                    kernel,
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 16 | 120) {
                memory::task_output(
                    &mut state,
                    i.imm,
                    profile,
                    maps.unwrap_or_default(),
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 55 | 56 | 119) {
                memory::perf_value(
                    &mut state,
                    i.imm,
                    profile,
                    access,
                    maps.unwrap_or_default(),
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 87..=89) {
                memory::map_sequence(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 59 | 64) {
                memory::socket_control(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    expected_attach_type,
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 116 {
                memory::tcp_ack(
                    &mut state,
                    profile,
                    expected_attach_type,
                    maps.unwrap_or_default(),
                    kernel,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 49 | 57) {
                memory::socket_option(
                    &mut state,
                    i.imm,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    expected_attach_type,
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 183..=185) {
                memory::function_value(
                    &mut state,
                    i.imm,
                    profile,
                    expected_attach_type,
                    maps.unwrap_or_default(),
                    &mut stack_depths,
                    steps,
                )?;
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && i.imm == 195 {
                let Some((map, owner)) = read(&state.regs, 1)?.map_handle()
                else {
                    return Err(reject(pc, "per-CPU lookup map argument"));
                };
                let info = &maps.unwrap()[map];
                if !matches!(info.map_type, 5 | 6 | 10) {
                    return Err(reject(pc, "per-CPU lookup map kind"));
                }
                if read(&state.regs, 3)?.scalar().is_none()
                    && !profile.privileged
                {
                    return Err(reject(pc, "per-CPU lookup CPU argument"));
                }
                let key = read(&state.regs, 2)?;
                map_key_access(
                    &mut state,
                    key,
                    info.key_size.to_usize(),
                    profile,
                    &mut stack_depths,
                    maps.unwrap(),
                )?;
                if let Some(owner) = owner {
                    state.map_origins.insert(steps, owner);
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::MapElementOrNull {
                    map,
                    identity: steps,
                };
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 0 && matches!(i.imm, 1..=3) {
                let Some((map, owner)) = read(&state.regs, 1)?.map_handle()
                else {
                    return Err(reject(pc, "map helper descriptor argument"));
                };
                let key = read(&state.regs, 2)?;
                let info = &maps.unwrap()[map];
                if matches!(info.map_type, 3 | 4 | 7 | 8 | 16 | 19..=24 | 26..=32 | 34)
                {
                    return Err(reject(pc, "event map helper operation"));
                }
                if i.imm != 1 && matches!(info.map_type, 12..=14 | 17 | 25) {
                    return Err(reject(pc, "map helper operation kind"));
                }
                if matches!(info.map_type, 12 | 13) {
                    map_nonnull(pc, map, steps, maps.unwrap())?;
                }
                if i.imm != 1
                    && matches!(info.map_type, 15 | 18)
                    && !(matches!(
                        profile.program_type,
                        1 | 3 | 4 | 6 | 21 | 22 | 30
                    ) || profile.program_type == 26 && attach_type == 28
                        || profile.program_type == 13 && i.imm == 3)
                {
                    return Err(reject(
                        pc,
                        "socket map update attachment policy",
                    ));
                }
                if i.imm != 1 && info.flags & (1 << 7) != 0 {
                    return Err(reject(pc, "map helper write permission"));
                }
                let constant_key = map_key_access(
                    &mut state,
                    key,
                    info.key_size.to_usize(),
                    profile,
                    &mut stack_depths,
                    maps.unwrap(),
                )?;
                if i.imm == 2 {
                    if matches!(info.map_type, 15 | 18) {
                        if !matches!(
                            read(&state.regs, 3)?,
                            Value::Socket {
                                nullable: false,
                                ..
                            }
                        ) {
                            memory::object_argument(
                                &state,
                                3,
                                b"sock_common",
                                maps.unwrap(),
                                kernel,
                            )?;
                        }
                    } else {
                        let value = read(&state.regs, 3)?;
                        map_key_access(
                            &mut state,
                            value,
                            info.value_size.to_usize(),
                            profile,
                            &mut stack_depths,
                            maps.unwrap(),
                        )?;
                    }
                    if read(&state.regs, 4)?.scalar().is_none()
                        && !profile.privileged
                    {
                        return Err(reject(pc, "map update flag pointer"));
                    }
                }
                if i.imm == 1
                    && let Some(owner) = owner
                {
                    state.map_origins.insert(steps, owner);
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = if i.imm != 1 {
                    Value::numeric(Number::unknown(), steps << 4)
                } else if matches!(info.map_type, 15 | 17 | 18) {
                    let referenced = info.map_type != 17;
                    if referenced {
                        state.references.insert(steps);
                    }
                    Value::Socket {
                        identity: steps,
                        nullable: true,
                        common: false,
                        tcp: false,
                        xdp: !referenced,
                        reference: referenced.then_some(steps),
                        null_releases: referenced,
                    }
                } else if profile.bpf_capable
                    && matches!(info.map_type, 2 | 6)
                    && constant_key
                        .is_some_and(|key| key < u64::from(info.max_entries))
                {
                    Value::MapElement {
                        map,
                        offset: 0,
                        identity: steps,
                    }
                } else {
                    Value::MapElementOrNull {
                        map,
                        identity: steps,
                    }
                };
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
            if i.src == 2 && i.imm == 0 && i.off == 0 {
                return Err(reject(pc, "reachable zero kernel function ID"));
            }
            if i.src == 2 {
                let mut tree_callback = None;
                let mut asynchronous = None;
                let branch = kfunc::call(
                    &mut state,
                    i,
                    Inputs {
                        profile,
                        access,
                        maps: maps.unwrap_or_default(),
                        btf,
                        kernel,
                    },
                    expected_attach_type,
                    &mut stack_depths,
                    steps,
                    &mut tree_callback,
                    &mut asynchronous,
                )?;
                if kfunc::throws(i, kernel) {
                    if exception_entry.is_none()
                        && state.frames[0].function == 0
                    {
                        program_return(
                            pc,
                            state.regs[1],
                            profile,
                            attach_type,
                            kernel,
                        )?;
                    }
                    completed += 1;
                    continue;
                }
                state.pc = next;
                if let Some(callback) = asynchronous {
                    if async_callbacks.insert((
                        callback.entry,
                        callback.map,
                        callback.kind,
                    )) {
                        let function =
                            starts.binary_search(&callback.entry).map_err(
                                |_| reject(pc, "asynchronous callback entry"),
                            )?;
                        let callee = callback.state(
                            &state,
                            &maps.unwrap()[callback.map],
                            function,
                            steps,
                        );
                        pending.push((callee, None));
                    }
                }
                if let Some(callback) = tree_callback {
                    if state.frames.len() >= 8 {
                        return Err(reject(pc, "call frame limit"));
                    }
                    let function =
                        starts.binary_search(&callback.entry).map_err(
                            |_| reject(pc, "tree comparison callback entry"),
                        )?;
                    if state
                        .frames
                        .iter()
                        .any(|frame| frame.function == function)
                    {
                        return Err(reject(
                            pc,
                            "recursive tree comparison callback",
                        ));
                    }
                    let from = state.frames.last().unwrap().function;
                    if !calls[from].contains(&function) {
                        calls[from].push(function);
                    }
                    let mut callee = state.clone();
                    let mut frame = Frame::new(
                        function,
                        next,
                        state.regs[6..10].try_into().unwrap(),
                    );
                    frame.tree_callback = true;
                    let depth = callee.frames.len();
                    callee.frames.push(frame);
                    callee.regs.fill(Value::Unset);
                    callee.regs[1..3].copy_from_slice(&callback.arguments);
                    callee.regs[10] = Value::Stack {
                        frame: depth,
                        offset: 0,
                    };
                    callee.pc = callback.entry;
                    pending.push((callee, parent));
                }
                if let Some(mut branch) = branch {
                    branch.pc = next;
                    pending.push((branch, parent));
                }
                pending.push((state, parent));
                continue;
            }
            if i.src != 1 {
                if i.src == 0
                    && let Some(kernel) = kernel
                {
                    let limit = kernel
                        .types
                        .enum_values(b"bpf_func_id")
                        .map_err(|error| btf::type_error(pc, error))?
                        .into_iter()
                        .find(|(name, _)| name == b"__BPF_FUNC_MAX_ID")
                        .map(|(_, limit)| limit);
                    if limit.is_some_and(|limit| {
                        i.imm <= 0 || i64::from(i.imm) >= limit
                    }) {
                        return Err(reject(
                            pc,
                            "helper identifier outside target table",
                        ));
                    }
                }
                return Err(unsupported(pc, "kernel helper or kfunc effect"));
            }
            if state.frames.len() >= 8 {
                return Err(reject(pc, "call frame limit"));
            }
            let destination = target(pc, i64::from(i.imm), n)?;
            if let Some(function) = functions
                .as_ref()
                .and_then(|table| table.get(function_at(destination)))
                .filter(|function| function.linkage != 0)
            {
                if !state.locks.is_empty() {
                    return Err(reject(
                        pc,
                        "global call with active spin lock",
                    ));
                }
                if !function.scalar_return {
                    return Err(reject(
                        pc,
                        "global function scalar return type",
                    ));
                }
                if function.invalid_arguments {
                    return Err(reject(
                        pc,
                        "global function argument dimensions",
                    ));
                }
                let count = function.argument_count.ok_or_else(|| {
                    unsupported(pc, "global BTF function arguments")
                })?;
                let mut arguments = [Value::Unset; 5];
                for register in 1..=count {
                    let value = state.regs[register];
                    if value == Value::Unset {
                        return Err(reject(
                            pc,
                            "uninitialized global function argument",
                        ));
                    }
                    let identity = (steps << 4) | register;
                    arguments[register - 1] = if function.dynptr_arguments
                        & (1 << (register - 1))
                        != 0
                    {
                        dynptr::get(&state, value, false, &mut stack_depths)?;
                        Value::Dynptr(dynptr::Object::formal(identity))
                    } else if function.arena_arguments & (1 << (register - 1))
                        != 0
                    {
                        if value != Value::Arena && value.scalar().is_none() {
                            return Err(reject(
                                pc,
                                "global function arena argument",
                            ));
                        }
                        Value::numeric(Number::unknown(), identity)
                    } else if let Some((size, nullable, untrusted)) =
                        function.memory_arguments[register - 1]
                    {
                        if !untrusted {
                            if value == Value::Scalar(Some(0)) {
                                if !nullable {
                                    return Err(reject(
                                        pc,
                                        "global function nonnull memory argument",
                                    ));
                                }
                            } else {
                                let (pointer, may_be_null) = match value {
                                    Value::MapElementOrNull {
                                        map,
                                        identity,
                                    } => (
                                        map_nonnull(
                                            pc,
                                            map,
                                            identity,
                                            maps.unwrap_or_default(),
                                        )?,
                                        true,
                                    ),
                                    Value::Memory(mut region) => {
                                        let nullable = region.bounds.nullable;
                                        region.bounds.nullable = false;
                                        (Value::Memory(region), nullable)
                                    }
                                    Value::Ring(mut allocation) => {
                                        let nullable = allocation.nullable;
                                        allocation.nullable = false;
                                        (Value::Ring(allocation), nullable)
                                    }
                                    _ => (value, false),
                                };
                                if may_be_null && !nullable {
                                    return Err(reject(
                                        pc,
                                        "global function nonnull memory argument",
                                    ));
                                }
                                ring::read_memory(
                                    &mut state,
                                    pointer,
                                    size.to_usize(),
                                    profile,
                                    maps.unwrap_or_default(),
                                    &mut stack_depths,
                                )?;
                                memory::write_memory(
                                    &mut state,
                                    pointer,
                                    Number::constant(u64::from(size)),
                                    profile,
                                    maps.unwrap_or_default(),
                                    &mut stack_depths,
                                )?;
                            }
                        }
                        Value::Memory(memory::Region {
                            bounds: Allocation {
                                identity,
                                nullable,
                                size,
                                fixed: 0,
                                offset: Number::constant(0),
                            },
                            read_only: untrusted,
                            untrusted,
                            rcu: false,
                            fixed_only: false,
                            reference: None,
                            dynptr: None,
                            local_type: None,
                        })
                    } else if let Some((target, nullable, trusted)) =
                        function.kernel_arguments[register - 1]
                    {
                        if trusted
                            && !(nullable && value == Value::Scalar(Some(0)))
                        {
                            let Value::Kernel(pointer) = value else {
                                return Err(reject(
                                    pc,
                                    "global function kernel object argument",
                                ));
                            };
                            if pointer.untrusted
                                || pointer.nullable && !nullable
                                || pointer.trusted != Some(true)
                                    && pointer.reference.is_none()
                                || pointer.variable.exact() != Some(0)
                                || pointer.offset != 0
                            {
                                return Err(reject(
                                    pc,
                                    "global function trusted argument",
                                ));
                            }
                            let catalog = pointer.owner.catalog(
                                pc,
                                maps.unwrap_or_default(),
                                kernel,
                            )?;
                            let expected = kernel
                                .ok_or_else(|| {
                                    unsupported(
                                        pc,
                                        "global kernel argument metadata",
                                    )
                                })?
                                .types;
                            if !Arc::ptr_eq(catalog, expected)
                                || !catalog
                                    .matches_at(pointer.target, 0, target, true)
                                    .map_err(|error| {
                                        btf::type_error(pc, error)
                                    })?
                            {
                                return Err(reject(
                                    pc,
                                    "global function kernel argument type",
                                ));
                            }
                        }
                        Value::Kernel(KernelPointer {
                            owner: KernelOwner::Program,
                            target,
                            offset: 0,
                            variable: Number::constant(0),
                            nullable,
                            borrowed: true,
                            trusted: Some(trusted),
                            untrusted: !trusted,
                            rcu: false,
                            reference: None,
                            null_releases: false,
                            identity,
                        })
                    } else if function.context_arguments & (1 << (register - 1))
                        != 0
                    {
                        if value != Value::Context(0) {
                            return Err(reject(
                                pc,
                                "global function context argument",
                            ));
                        }
                        Value::Context(0)
                    } else {
                        if value.scalar().is_none() {
                            return Err(reject(
                                pc,
                                "global function scalar argument",
                            ));
                        }
                        Value::numeric(Number::unknown(), identity)
                    };
                }
                let inherited_irq = state.irq_disabled();
                let inherited_rcu = state.explicit_rcu();
                let inherited_preempt = state.preempt_disabled();
                let asynchronous = state.frames[0].asynchronous;
                if global_functions.insert((
                    destination,
                    inherited_irq,
                    inherited_rcu,
                    inherited_preempt,
                    asynchronous,
                )) {
                    let mut callee = State {
                        pc: destination,
                        regs: [Value::Unset; 11],
                        frames: vec![Frame::new(
                            function_at(destination),
                            0,
                            [Value::Unset; 4],
                        )],
                        references: BTreeSet::new(),
                        context_references: BTreeMap::new(),
                        object_layouts: state.object_layouts.clone(),
                        map_origins: BTreeMap::new(),
                        modified_context: false,
                        may_goto_depth: 0,
                        locks: Vec::new(),
                        irq: Vec::new(),
                        inherited_irq,
                        rcu_depth: 0,
                        inherited_rcu,
                        preempt_depth: 0,
                        inherited_preempt,
                        buffer_access: [0; 2],
                        syscall_access: 0,
                    };
                    callee.regs[1..1 + count]
                        .copy_from_slice(&arguments[..count]);
                    callee.frames[0].asynchronous = asynchronous;
                    callee.regs[10] = Value::Stack {
                        frame: 0,
                        offset: 0,
                    };
                    pending.push((callee, None));
                }
                if packet_mutations[function_at(destination)] {
                    memory::invalidate_packet(&mut state, profile, steps);
                }
                state.regs[1..6].fill(Value::Unset);
                state.regs[0] = Value::numeric(Number::unknown(), steps << 4);
                state.pc = next;
                pending.push((state, parent));
                continue;
            }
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
            let kind = if read(&state.regs, i.dst)? == Value::Arena {
                3
            } else {
                2
            };
            if access_kinds[pc] != 0 && access_kinds[pc] != kind {
                return Err(reject(
                    pc,
                    "atomic instruction mixes address spaces",
                ));
            }
            access_kinds[pc] = kind;
            atomic(
                &mut state,
                i,
                Inputs {
                    profile,
                    access,
                    maps: maps.unwrap_or_default(),
                    btf,
                    kernel,
                },
                &mut stack_depths,
                maps,
                steps << 4,
                expected_attach_type,
            )?;
        } else if class == 0 {
            if !state.locks.is_empty() {
                return Err(reject(pc, "packet load with active spin lock"));
            }
            if !matches!(profile.program_type, 1 | 3 | 4) {
                return Err(reject(pc, "packet load program type"));
            }
            if state.frames.len() != 1 {
                let function = state.frames.last().unwrap().function;
                match functions.as_ref().and_then(|table| table.get(function)) {
                    Some(function) if function.scalar_return => {}
                    Some(_) => {
                        return Err(reject(
                            pc,
                            "packet load subprogram return type",
                        ));
                    }
                    None => {
                        return Err(unsupported(
                            pc,
                            "packet load subprogram BTF return type",
                        ));
                    }
                }
            }
            if read(&state.regs, 6)? != Value::Context(0) {
                return Err(reject(pc, "packet load context register"));
            }
            if i.code & 0xe0 == 0x40 {
                read(&state.regs, i.src)?;
            }
            state.regs[1..6].fill(Value::Unset);
            state.regs[0] = Value::numeric(Number::unknown(), steps << 4);
        } else {
            return Err(unsupported(pc, "instruction effect"));
        }
        state.pc = next;
        pending.push((state, parent));
    }
    if completed == 0 {
        return Err(reject(0, "program exit"));
    }
    let mut combined = vec![0usize; starts.len()];
    let mut own_stack = vec![0usize; starts.len()];
    let private_minimum = match stack_mode {
        StackMode::JitPrivate { minimum }
            if (matches!(profile.program_type, 2 | 5 | 7 | 17)
                || profile.program_type == 26
                    && expected_attach_type != 28
                || profile.program_type == 27
                    && access.operator_private_stack == Some(true))
                && !insns
                    .iter()
                    .any(|i| i.code == 0x85 && i.src == 0 && i.imm == 12) =>
        {
            Some(minimum)
        }
        _ => None,
    };
    let order = call_order(&calls, &starts)?;
    let mut private_functions = vec![false; starts.len()];
    private_functions[0] = private_minimum.is_some();
    let mut shared_functions = vec![false; starts.len()];
    for entry in async_callbacks
        .iter()
        .map(|&(entry, _, _)| entry)
        .chain(exception_entry)
    {
        shared_functions[function_at(entry)] = true;
    }
    for &function in order.iter().rev() {
        for &callee in &calls[function] {
            private_functions[callee] |= private_functions[function];
            shared_functions[callee] |= shared_functions[function];
        }
    }
    for &function in &order {
        let own = match stack_mode {
            StackMode::Jit | StackMode::JitPrivate { .. } => {
                stack_depths[function].div_ceil(16) * 16
            }
            StackMode::Interpreter => {
                stack_depths[function].max(1).div_ceil(32) * 32
            }
        };
        let callees = calls[function]
            .iter()
            .map(|&callee| combined[callee])
            .max()
            .unwrap_or(0);
        own_stack[function] = own;
        combined[function] = if private_functions[function]
            && !shared_functions[function]
            && private_minimum.is_some_and(|minimum| own >= minimum)
        {
            callees
        } else {
            own + callees
        };
        if combined[function] > 512 {
            if profile.program_type == 27
                && access.operator_private_stack.is_none()
            {
                return Err(unsupported(
                    starts[function],
                    "operator private stack policy",
                ));
            }
            return Err(reject(starts[function], "combined call stack limit"));
        }
    }
    let mut callers = vec![0usize; starts.len()];
    for &function in order.iter().rev() {
        let end = starts.get(function + 1).copied().unwrap_or(n);
        if function != 0
            && callers[function] >= 256
            && insns[starts[function]..end]
                .iter()
                .any(|i| i.code == 0x85 && i.src == 0 && i.imm == 12)
        {
            return Err(reject(
                starts[function],
                "tail call ancestor stack limit",
            ));
        }
        for &callee in &calls[function] {
            callers[callee] =
                callers[callee].max(callers[function] + own_stack[function]);
        }
    }
    Ok((
        steps,
        loop_sites
            .into_iter()
            .filter_map(|(pc, entry)| entry.map(|_| pc))
            .collect(),
        kernel_loads.into_iter().collect(),
        access_kinds
            .iter()
            .enumerate()
            .filter_map(|(pc, &kind)| (kind == 3).then_some(pc))
            .collect(),
        tracepoint_context_loads.into_iter().collect(),
        required_tracepoint_buffer,
        required_iterator_buffers,
        required_syscall_context,
        access_kinds
            .iter()
            .enumerate()
            .filter_map(|(pc, &kind)| match kind {
                4 => Some((pc, false)),
                5 => Some((pc, true)),
                _ => None,
            })
            .collect(),
        context_reads.into_iter().collect(),
        executed
            .into_iter()
            .enumerate()
            .filter_map(|(pc, reached)| (!reached).then_some(pc))
            .collect(),
    ))
}

fn register_access(i: Instruction) -> (u16, u16) {
    let i = i.ordered_memory().unwrap_or(i);
    let destination = 1 << i.dst;
    let source = 1 << i.src;
    match i.code & 7 {
        0 if i.code == 0x18 => (0, destination),
        0 => (
            (1 << 6) | if i.code & 0xe0 == 0x40 { source } else { 0 },
            0x3f,
        ),
        1 => (source, destination),
        2 => (destination, 0),
        3 if i.code & 0xe0 == 0x60 => (destination | source, 0),
        4 | 7 => {
            let op = i.code & 0xf0;
            (
                (if op == 0xb0 { 0 } else { destination })
                    | if i.code & 8 != 0 && op != 0xd0 {
                        source
                    } else {
                        0
                    },
                destination,
            )
        }
        5 | 6 if i.code == 0x95 => (1, 0),
        5 if i.code == 0xe5 => (0, 0),
        5 | 6 if i.code == 0x85 => {
            if i.src == 0 && matches!(i.imm, 5 | 7) {
                (0, 0x3f)
            } else {
                (0x3e, 0x3f)
            }
        }
        5 if i.code == 0x0d => (destination, 0),
        5 | 6 if i.code & 0xf0 == 0 => (0, 0),
        5 | 6 => (destination | if i.code & 8 != 0 { source } else { 0 }, 0),
        _ => (0x7ff, 0),
    }
}

fn visit_values(state: &mut State, mut visit: impl FnMut(&mut Value)) {
    for value in &mut state.regs {
        visit(value);
    }
    for frame in &mut state.frames {
        for value in &mut frame.saved {
            visit(value);
        }
        if let Some(arguments) = &mut frame.callback {
            for value in arguments {
                visit(value);
            }
        }
        for value in frame.spills.values_mut() {
            visit(value);
        }
        for (_, value) in frame.scalar_slots.values_mut() {
            visit(value);
        }
    }
}

fn rebase_numbers(state: &mut State) {
    let mut bases = BTreeMap::<usize, Option<(i32, bool)>>::new();
    visit_values(state, |value| {
        if let Value::Bounded {
            identity, offset, ..
        } = *value
            && identity != usize::MAX
        {
            let (offset, wide) = offset.unwrap_or((0, true));
            let base = bases.entry(identity).or_insert(Some((offset, wide)));
            if base.is_some_and(|(base, width)| {
                width != wide || offset.checked_sub(base).is_none()
            }) {
                *base = None;
            }
        }
    });
    visit_values(state, |value| {
        if let Value::Bounded {
            identity, offset, ..
        } = value
            && let Some(Some((base, wide))) = bases.get(identity)
        {
            let delta = offset.unwrap_or((0, true)).0 - base;
            *offset = if delta == 0 && *wide {
                None
            } else {
                Some((delta, *wide))
            };
        }
    });
}

fn widen_break_state(
    state: &mut State,
    previous: &State,
    live: u16,
    thresholds: &scalar::Thresholds,
) {
    if state.frames.len() != previous.frames.len()
        || state.frames.iter().zip(&previous.frames).any(|(a, b)| {
            a.function != b.function || a.return_pc != b.return_pc
        })
    {
        return;
    }
    // Keep induction values precise while a loop fills or drains pointer
    // slots. Widening the index before those slots stabilize loses the
    // relation between the initialized prefix and its length.
    if state
        .frames
        .iter()
        .zip(&previous.frames)
        .any(|(current, old)| {
            !current
                .spills
                .iter()
                .filter_map(|(&at, value)| {
                    value.number().is_none().then_some(at)
                })
                .eq(old.spills.iter().filter_map(|(&at, value)| {
                    value.number().is_none().then_some(at)
                }))
        })
    {
        return;
    }
    if state.regs.iter().zip(previous.regs).enumerate().any(
        |(index, (value, old))| {
            live & (1 << index) != 0
                && value.map_address().is_some()
                && value.map_address() != old.map_address()
        },
    ) {
        return;
    }
    let mut pairs = state
        .regs
        .iter()
        .copied()
        .zip(previous.regs)
        .enumerate()
        .filter_map(|(index, pair)| (live & (1 << index) != 0).then_some(pair))
        .collect::<Vec<_>>();
    for (current, old) in state.frames.iter().zip(&previous.frames) {
        pairs.extend(current.saved.into_iter().zip(old.saved));
        if let Some(arguments) = current.callback {
            pairs.extend(
                arguments
                    .into_iter()
                    .zip(old.callback.unwrap_or([Value::Unset; 5])),
            );
        }
        for (offset, &value) in &current.spills {
            pairs.push((
                value,
                old.spills.get(offset).copied().unwrap_or(Value::Unset),
            ));
        }
        for (offset, &(width, value)) in &current.scalar_slots {
            let before = old
                .scalar_slots
                .get(offset)
                .filter(|(old_width, _)| *old_width == width)
                .map(|(_, value)| *value)
                .unwrap_or(Value::Unset);
            pairs.push((value, before));
        }
    }
    let mut bases = BTreeMap::new();
    let mut lost = BTreeSet::new();
    for (current, old) in pairs {
        let Value::Bounded {
            identity, offset, ..
        } = current
        else {
            continue;
        };
        if identity == usize::MAX {
            continue;
        }
        let (delta, wide) = offset.unwrap_or((0, true));
        let (base, base_wide, before) =
            *bases.entry(identity).or_insert((delta, wide, old));
        let expected = i64::from(delta) - i64::from(base);
        let same = match (old, before) {
            (
                Value::Bounded {
                    identity: left,
                    offset: lo,
                    ..
                },
                Value::Bounded {
                    identity: right,
                    offset: ro,
                    ..
                },
            ) if left != usize::MAX && left == right => {
                let (lo, lw) = lo.unwrap_or((0, true));
                let (ro, rw) = ro.unwrap_or((0, true));
                lw == rw
                    && lw == wide
                    && i64::from(lo) - i64::from(ro) == expected
            }
            _ => match (
                old.number().and_then(Number::exact),
                before.number().and_then(Number::exact),
            ) {
                (Some(left), Some(right)) if wide => {
                    left.wrapping_sub(right) == expected.cast_unsigned()
                }
                (Some(left), Some(right)) => {
                    left.low_half().wrapping_sub(right.low_half())
                        == expected.cast_unsigned().low_half()
                }
                _ => false,
            },
        };
        if wide != base_wide || !same {
            lost.insert(identity);
        }
    }
    let widen = |current: &mut Value, old: Value| {
        if let (Some(number), Some(before)) = (current.number(), old.number()) {
            if number != before {
                let widened = number.widened(before, thresholds);
                *current = match *current {
                    Value::Bounded {
                        identity, offset, ..
                    } if !lost.contains(&identity) => Value::Bounded {
                        number: widened,
                        identity,
                        offset,
                    },
                    _ => Value::numeric(widened, usize::MAX),
                };
            } else if matches!(current, Value::Bounded { identity, .. } if lost.contains(identity))
            {
                *current = Value::numeric(number, usize::MAX);
            }
        }
    };
    for (index, (current, old)) in
        state.regs.iter_mut().zip(previous.regs).enumerate()
    {
        if live & (1 << index) != 0 {
            widen(current, old);
        }
    }
    for (current, old) in state.frames.iter_mut().zip(&previous.frames) {
        for (value, before) in current.saved.iter_mut().zip(old.saved) {
            widen(value, before);
        }
        if let (Some(values), Some(before)) =
            (&mut current.callback, old.callback)
        {
            for (value, old) in values.iter_mut().zip(before) {
                widen(value, old);
            }
        }
        for (offset, value) in &mut current.spills {
            if let Some(&before) = old.spills.get(offset) {
                widen(value, before);
            }
        }
        for (offset, (width, value)) in &mut current.scalar_slots {
            if let Some(&(old_width, before)) = old.scalar_slots.get(offset)
                && *width == old_width
            {
                widen(value, before);
            }
        }
        for (offset, byte) in current.stack.iter_mut().enumerate() {
            if *byte <= 256
                && old.stack[offset] <= 256
                && *byte != old.stack[offset]
            {
                *byte = 256;
                current.zero_bytes[offset] = false;
            }
        }
    }
}

fn canonical_state(
    mut state: State,
    live: u16,
    disposable_stack: bool,
) -> State {
    fn name(identity: &mut usize, names: &mut BTreeMap<usize, usize>) {
        let next = names.len();
        *identity = *names.entry(*identity).or_insert(next);
    }
    state.may_goto_depth = 0;
    state.buffer_access = [0; 2];
    state.syscall_access = 0;
    for (index, value) in state.regs.iter_mut().enumerate() {
        if live & (1 << index) == 0 {
            *value = Value::Unset;
        }
    }
    if disposable_stack {
        for frame in &mut state.frames {
            frame.stack.fill(257);
            frame.spills.clear();
            frame.scalar_slots.clear();
            frame.zero_bytes.fill(false);
            frame.allocated_stack = 0;
        }
    }
    let mut occurrences = BTreeMap::<usize, usize>::new();
    visit_values(&mut state, |value| {
        if let Value::Bounded { identity, .. } = value
            && *identity != usize::MAX
        {
            *occurrences.entry(*identity).or_default() += 1;
        }
    });
    visit_values(&mut state, |value| {
        if let Value::Bounded {
            identity, offset, ..
        } = value
            && occurrences.get(identity) == Some(&1)
        {
            // A single live occurrence carries bounds but no equality
            // relation. Preserve identities shared by registers, spills,
            // saved caller values and callback arguments.
            *identity = usize::MAX;
            *offset = None;
        }
    });
    let mut numbers = BTreeMap::new();
    let mut pointers = BTreeMap::new();
    let mut sockets = BTreeMap::new();
    let mut kernels = BTreeMap::new();
    let mut packets = BTreeMap::from([(0, 0)]);
    let mut allocations = BTreeMap::new();
    let mut dynptrs = BTreeMap::new();
    let mut map_objects = BTreeMap::new();
    let mut references = BTreeMap::new();
    for reference in state.context_references.values_mut() {
        name(reference, &mut references);
    }
    let mut rename = |value: &mut Value| {
        let reference = match value {
            Value::Ring(allocation) => Some(&mut allocation.identity),
            Value::Memory(region) => {
                name(&mut region.bounds.identity, &mut allocations);
                if let Some((identity, _)) = &mut region.dynptr {
                    name(identity, &mut dynptrs);
                }
                region.reference.as_mut()
            }
            Value::Dynptr(object) => {
                name(&mut object.identity, &mut dynptrs);
                object.reference.as_mut()
            }
            Value::Kernel(pointer) => pointer.reference.as_mut(),
            Value::Socket { reference, .. } => reference.as_mut(),
            _ => None,
        };
        if let Some(reference) = reference {
            name(reference, &mut references);
        }
        let (identity, names) = match value {
            Value::Bounded { identity, .. } if *identity != usize::MAX => {
                (identity, &mut numbers)
            }
            Value::MapElementOrNull { identity, .. }
            | Value::MapElement { identity, .. }
            | Value::MapRange { identity, .. } => (identity, &mut pointers),
            Value::InnerMap { identity, .. } => (identity, &mut map_objects),
            Value::Socket { identity, .. } => (identity, &mut sockets),
            Value::Kernel(KernelPointer { identity, .. }) => {
                (identity, &mut kernels)
            }
            Value::PacketVariable { identity, .. } => (identity, &mut packets),
            Value::Buffer(memory::Buffer { identity, .. }) => {
                (identity, &mut allocations)
            }
            _ => return,
        };
        name(identity, names);
    };
    for value in &mut state.regs {
        rename(value);
    }
    for frame in &mut state.frames {
        for value in &mut frame.saved {
            rename(value);
        }
        if let Some(arguments) = &mut frame.callback {
            for value in arguments {
                rename(value);
            }
        }
        for value in frame.spills.values_mut() {
            rename(value);
        }
        for (_, value) in frame.scalar_slots.values_mut() {
            rename(value);
        }
    }
    for frame in &mut state.frames {
        for object in frame.dynptrs.values_mut() {
            name(&mut object.identity, &mut dynptrs);
            if let Some(reference) = &mut object.reference {
                name(reference, &mut references);
            }
        }
        for cursor in frame.iterators.values_mut() {
            name(&mut cursor.reference, &mut references);
        }
    }
    state.references = state
        .references
        .into_iter()
        .map(|mut reference| {
            name(&mut reference, &mut references);
            reference
        })
        .collect();
    for irq::Lock {
        identity, owner, ..
    } in &mut state.locks
    {
        name(
            identity,
            match owner {
                irq::LockOwner::Map(_) => &mut pointers,
                irq::LockOwner::Allocated => &mut allocations,
            },
        );
    }
    state.map_origins = state
        .map_origins
        .into_iter()
        .filter_map(|(identity, mut owner)| {
            let identity = *pointers.get(&identity)?;
            name(&mut owner, &mut map_objects);
            Some((identity, owner))
        })
        .collect();
    state
}

fn refine_number(
    state: &mut State,
    register: usize,
    number: Number,
    fresh: usize,
) -> bool {
    let Value::Bounded {
        identity, offset, ..
    } = state.regs[register]
    else {
        state.regs[register] = Value::numeric(number, fresh);
        return true;
    };
    if identity == usize::MAX {
        state.regs[register] = Value::numeric(number, fresh);
        return true;
    }
    let mut possible = true;
    let mut replace = |value: &mut Value| {
        if let Value::Bounded {
            number: old,
            identity: id,
            offset: target_offset,
        } = *value
            && id == identity
        {
            let (from, from_wide) = offset.unwrap_or((0, true));
            let (to, to_wide) = target_offset.unwrap_or((0, true));
            let wide = from_wide && to_wide;
            let translated = Number::arithmetic(
                if wide { number } else { number.narrow() },
                Number::constant(
                    (i64::from(to) - i64::from(from)).cast_unsigned(),
                ),
                Instruction {
                    code: if wide { 0x07 } else { 0x04 },
                    dst: 0,
                    src: 0,
                    off: 0,
                    imm: 0,
                },
            );
            if let Some(number) = old.intersect(translated, !wide) {
                *value = Value::Bounded {
                    number,
                    identity,
                    offset: target_offset,
                };
            } else {
                possible = false;
            }
        }
    };
    for value in &mut state.regs {
        replace(value);
    }
    for frame in &mut state.frames {
        for value in &mut frame.saved {
            replace(value);
        }
        if let Some(arguments) = &mut frame.callback {
            for value in arguments {
                replace(value);
            }
        }
        for (&start, value) in &mut frame.spills {
            replace(value);
            if let Some(v) = value.scalar().flatten() {
                for byte in 0..8 {
                    frame.stack[start + byte] =
                        (v >> (byte * 8)).low_half().low_half() & 255;
                }
                frame.scalar_slots.insert(start, (8, *value));
            }
        }
        for (_, value) in frame.scalar_slots.values_mut() {
            replace(value);
        }
    }
    possible
}

fn map_nonnull(
    pc: usize,
    map: usize,
    identity: usize,
    maps: &[MapInfo],
) -> Result<Value, Box<Decision>> {
    let info = maps
        .get(map)
        .ok_or_else(|| reject(pc, "map result metadata"))?;
    if matches!(info.map_type, 12 | 13) {
        let inner = info
            .inner_map
            .ok_or_else(|| unsupported(pc, "inner map metadata"))?;
        let template = maps
            .get(inner)
            .ok_or_else(|| reject(pc, "inner map metadata index"))?;
        if matches!(template.map_type, 12 | 13) || template.inner_map.is_some()
        {
            return Err(reject(pc, "inner map nesting"));
        }
        btf::map_fields(template)?;
        Ok(Value::InnerMap {
            map: inner,
            identity,
        })
    } else {
        Ok(Value::MapElement {
            map,
            offset: 0,
            identity,
        })
    }
}

fn refine_nullness(
    state: &mut State,
    nullable: Value,
    nonnull: Value,
    null: bool,
) {
    if null {
        if let Value::Ring(allocation) = nullable {
            state.references.remove(&allocation.identity);
        }
        if let Value::Memory(memory::Region {
            local_type: Some(_),
            reference: Some(reference),
            ..
        }) = nullable
        {
            state.references.remove(&reference);
        }
        if let Value::Kernel(KernelPointer {
            reference: Some(reference),
            null_releases: true,
            ..
        }) = nullable
        {
            state.references.remove(&reference);
        }
        if let Value::Socket {
            reference: Some(reference),
            null_releases: true,
            ..
        } = nullable
        {
            state.references.remove(&reference);
        }
    }
    let refined = if null {
        Value::Scalar(Some(0))
    } else {
        nonnull
    };
    for value in &mut state.regs {
        if *value == nullable {
            *value = refined;
        }
    }
    for frame in &mut state.frames {
        for value in &mut frame.saved {
            if *value == nullable {
                *value = refined;
            }
        }
        if let Some(arguments) = &mut frame.callback {
            for value in arguments {
                if *value == nullable {
                    *value = refined;
                }
            }
        }
        for (&start, value) in &mut frame.spills {
            if *value == nullable {
                *value = refined;
                if null {
                    frame.stack[start..start + 8].fill(0);
                    frame
                        .scalar_slots
                        .insert(start, (8, Value::Scalar(Some(0))));
                }
            }
        }
    }
}

fn stack_range_access(
    state: &mut State,
    frame_index: usize,
    fixed: i64,
    offset: Number,
    operation: (Instruction, usize, Option<Value>),
    stack_depths: &mut [usize],
    identity: usize,
) -> Result<Value, Box<Decision>> {
    let (instruction, width, stored) = operation;
    let pc = state.pc;
    let fixed = fixed
        .checked_add(i64::from(instruction.off))
        .ok_or_else(|| reject(pc, "stack offset overflow"))?;
    let address = offset.displaced(fixed);
    let (lo, hi) = address.signed_bounds();
    if lo < -512 || hi > -width.to_i64() {
        return Err(reject(pc, "stack access bounds"));
    }
    if (address.value | address.mask) & (width.to_u64() - 1) != 0 {
        return Err(reject(pc, "strict memory alignment"));
    }
    if stored.is_some_and(|value| value.stack_address().is_some())
        && frame_index != state.frames.len() - 1
    {
        return Err(reject(pc, "stack pointer spill into caller frame"));
    }
    let start = (512 + lo).to_usize();
    let end = (512 + hi).to_usize() + width;
    if stored.is_some() {
        dynptr::overwrite(state, frame_index, start, end, true)?;
    }
    let frame = state
        .frames
        .get_mut(frame_index)
        .ok_or_else(|| reject(pc, "expired stack frame"))?;
    stack_depths[frame.function] =
        stack_depths[frame.function].max((-lo).to_usize());
    frame.allocated_stack =
        frame.allocated_stack.max((-lo).to_usize()).div_ceil(8) * 8;
    let start = (512 + lo).to_usize();
    let end = (512 + hi).to_usize() + width;
    if let Some(value) = stored {
        let zero = value == Value::Scalar(Some(0));
        // Every possible slot loses its spill type. Existing zero spills and
        // zero bytes survive a variable write of zero, as in the kernel.
        frame.spills.retain(|&at, old| {
            at >= end
                || at + 8 <= start
                || zero && *old == Value::Scalar(Some(0))
        });
        frame.scalar_slots.retain(|&at, (_, old)| {
            at >= end
                || at + 8 <= start
                || zero && *old == Value::Scalar(Some(0))
        });
        for at in start..end {
            if !(zero && frame.stack[at] == 0) {
                frame.stack[at] = 256;
                frame.zero_bytes[at] = false;
            }
        }
        Ok(Value::Unset)
    } else {
        if frame.stack[start..end]
            .iter()
            .any(|&byte| byte >= irq::SLOT)
        {
            return Err(reject(pc, "opaque stack variable read"));
        }
        // Variable reads produce scalars even when their possible range
        // overlaps spilled pointers. Their address information is erased.
        Ok(if frame.zero_bytes[start..end].iter().all(|&zero| zero) {
            Value::Scalar(Some(0))
        } else {
            Value::numeric(
                Number::loaded(width, instruction.code & 0xe0 == 0x80),
                identity,
            )
        })
    }
}

/// Helper key reads span bytes, with the source region's access permission.
/// The returned value follows Linux's scalar spill and zero-byte key tracking.
fn map_key_access(
    state: &mut State,
    key: Value,
    size: usize,
    profile: Profile,
    stack_depths: &mut [usize],
    maps: &[MapInfo],
) -> Result<Option<u64>, Box<Decision>> {
    let pc = state.pc;
    if size == 0 {
        return Err(reject(pc, "empty map key"));
    }
    if let Some((map, fixed, offset)) = key.map_address() {
        let mut byte_profile = profile;
        byte_profile.flags &= !1;
        map_range_access(
            pc,
            (&maps[map], fixed, offset),
            size,
            false,
            byte_profile,
            None,
        )?;
        return Ok(None);
    }
    match key {
        Value::Buffer(buffer) => {
            buffer.access(state, 0, size, false, false)?;
            Ok(None)
        }
        Value::Memory(region) if !region.untrusted => {
            region.access(state, 0, size, false, false)?;
            Ok(None)
        }
        Value::Ring(allocation) => {
            allocation.access(pc, 0, size, false)?;
            Ok(None)
        }
        Value::Stack { frame, offset } => {
            if offset < -512 || offset > -size.to_i64() {
                return Err(reject(pc, "map key stack bounds"));
            }
            let frame = &state.frames[frame];
            let start = (512 + offset).to_usize();
            let end = start + size;
            if frame.stack[start..end]
                .iter()
                .any(|&byte| byte >= irq::SLOT)
            {
                return Err(reject(pc, "opaque stack map key"));
            }
            stack_depths[frame.function] =
                stack_depths[frame.function].max((-offset).to_usize());
            if !profile.privileged
                && (frame.stack[start..end].contains(&257)
                    || frame.spills.iter().any(|(&p, v)| {
                        p < end && p + 8 > start && v.scalar().is_none()
                    }))
            {
                return Err(reject(pc, "map key stack initialization"));
            }
            if start / 8 == (end - 1) / 8
                && frame.zero_bytes[start..end].iter().all(|&b| b)
            {
                return Ok(Some(0));
            }
            let slot = start & !7;
            Ok(frame.scalar_slots.get(&slot).and_then(|&(width, value)| {
                (start + size == slot + width)
                    .then_some(value.scalar().flatten())
                    .flatten()
            }))
        }
        Value::Packet { offset, range, .. }
        | Value::PacketVariable { offset, range, .. } => {
            if key.packet_address().unwrap().3.signed_bounds().0 < 0 {
                return Err(reject(pc, "negative packet key offset"));
            }
            if offset < 0
                || range < 0
                || offset > i64::from(range) - size.to_i64()
            {
                return Err(reject(pc, "map key packet bounds"));
            }
            Ok(None)
        }
        Value::StackRange {
            frame,
            fixed,
            offset,
        } => {
            if !profile.privileged {
                return Err(reject(pc, "variable stack helper privilege"));
            }
            let (lo, hi) = offset.displaced(fixed).signed_bounds();
            if lo < -512 || hi >= 0 || size > 512 || hi > -size.to_i64() {
                return Err(reject(pc, "variable stack helper bounds"));
            }
            let frame = &state.frames[frame];
            if frame.stack[(512 + lo).to_usize()..(512 + hi).to_usize() + size]
                .iter()
                .any(|&byte| byte >= irq::SLOT)
            {
                return Err(reject(pc, "opaque stack map key"));
            }
            stack_depths[frame.function] =
                stack_depths[frame.function].max((-lo).to_usize());
            Ok(None)
        }
        Value::Context(_) => Err(unsupported(pc, "map key context conversion")),
        _ => Err(reject(pc, "map key pointer argument")),
    }
}

fn context_access(
    state: &mut State,
    base: Value,
    operation: (Instruction, usize, Option<Value>),
    inputs: Inputs<'_>,
    attach_type: u32,
    abi: Option<ContextAbi>,
) -> Result<Value, Box<Decision>> {
    let (i, width, stored) = operation;
    let Inputs {
        profile, kernel, ..
    } = inputs;
    let pc = state.pc;
    let write = stored.is_some();
    if let Some((_, offset, range, variable, _)) = base.packet_address() {
        if write && matches!(profile.program_type, 8 | 10 | 11 | 19 | 21 | 22) {
            return Err(reject(pc, "program packet write policy"));
        }
        let offset = offset
            .checked_add(i64::from(i.off))
            .ok_or_else(|| reject(pc, "packet offset overflow"))?;
        if variable.signed_bounds().0 < 0
            || range < 0
            || offset < 0
            || offset > i64::from(range) - width.to_i64()
        {
            return Err(reject(pc, "packet access beyond established range"));
        }
        let address = variable.displaced(offset + 2);
        if profile.flags & 1 != 0
            && (address.value | address.mask) & (width.to_u64() - 1) != 0
        {
            return Err(reject(pc, "strict packet alignment"));
        }
        if let Some(value) = stored
            && value.scalar().is_none()
            && !profile.privileged
        {
            return Err(reject(pc, "pointer leakage into packet"));
        }
        return Ok(Value::Scalar(None));
    }
    if base == Value::PacketEnd {
        return Err(reject(pc, "packet end used as memory address"));
    }
    let socket = match base {
        Value::Socket { nullable: true, .. } => {
            return Err(reject(pc, "nullable socket memory access"));
        }
        Value::Socket {
            nullable: false, ..
        } => true,
        _ => false,
    };
    if !socket && base != Value::Context(0) {
        return Err(reject(pc, "modified context pointer access"));
    }
    if !profile.privileged && stored.is_some_and(|v| v.scalar().is_none()) {
        return Err(reject(pc, "pointer leakage into context"));
    }
    let offset = i64::from(i.off);
    if offset % width.to_i64() != 0 {
        return Err(reject(pc, "context offset or alignment"));
    }
    if profile.program_type == 5 && offset < 0 && !socket && !write {
        return Err(unsupported(pc, "tracepoint negative context span"));
    }
    if offset < 0 {
        return Err(reject(pc, "context offset or alignment"));
    }
    let offset = offset.to_usize();
    let signed = i.code & 0xe0 == 0x80;
    if profile.program_type == 15 && !socket {
        if write
            || offset + width > 12
            || if offset < 4 {
                width > 4 || offset % 4 + width > 4
            } else {
                width != 4
            }
        {
            return Err(reject(pc, "cgroup device context access"));
        }
        return Ok(Value::numeric(Number::loaded(width, signed), 0));
    }
    if matches!(base, Value::Socket { xdp: true, .. }) {
        if write || offset != 0 || width != 4 {
            return Err(reject(pc, "XDP socket field access"));
        }
        return Ok(Value::Scalar(None));
    }
    if matches!(base, Value::Socket { tcp: true, .. }) {
        let expected = if matches!(offset, 80 | 88) { 8 } else { 4 };
        if write || offset >= 112 || width != expected {
            return Err(reject(pc, "TCP socket field access"));
        }
        return Ok(Value::Scalar(None));
    }
    if socket || profile.program_type == 9 {
        if matches!(base, Value::Socket { common: true, .. })
            && (8..24).contains(&offset)
        {
            return Err(reject(pc, "socket common field access"));
        }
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
        let allowed = if socket {
            !write
        } else {
            match offset {
                0 | 16 | 20 => matches!(attach_type, 2 | 34),
                24..=27 => attach_type == 12 && !write,
                28..=43 => attach_type == 13 && !write,
                44..=47 => matches!(attach_type, 12 | 13) && !write,
                _ => !write,
            }
        };
        if !allowed {
            return Err(reject(pc, "socket attachment access policy"));
        }
        return Ok(Value::Scalar(None));
    }
    if profile.program_type == 13 {
        if offset >= 224 {
            return Err(reject(pc, "socket operations context bounds"));
        }
        if write {
            if !matches!(offset, 4 | 164) || width != 4 {
                return Err(reject(pc, "socket operations context write"));
            }
            return Ok(Value::Scalar(None));
        }
        let expected = if (168..208).contains(&offset) || offset >= 216 {
            8
        } else {
            4
        };
        if !(212..216).contains(&offset) && width != expected
            || (212..216).contains(&offset) && width > 4
        {
            return Err(reject(pc, "socket operations context field width"));
        }
        return Ok(match offset {
            184 if !signed => Value::Socket {
                identity: offset,
                nullable: true,
                common: false,
                tcp: false,
                xdp: false,
                reference: None,
                null_releases: false,
            },
            192 if !signed => Value::Packet {
                metadata: false,
                offset: 0,
                range: 0,
            },
            200 if !signed => Value::PacketEnd,
            184 | 192 | 200 => {
                return Err(reject(pc, "signed context pointer load"));
            }
            _ => Value::Scalar(None),
        });
    }
    if profile.program_type == 21 {
        if write {
            return Err(reject(pc, "reuseport context write"));
        }
        return match (offset, width) {
            (0, 8) => Ok(Value::Packet {
                metadata: false,
                offset: 0,
                range: 0,
            }),
            (8, 8) => Ok(Value::PacketEnd),
            (40 | 48, 8) => Ok(Value::Socket {
                identity: offset,
                nullable: offset == 48,
                common: offset == 48,
                tcp: false,
                xdp: false,
                reference: None,
                null_releases: false,
            }),
            (32, 4) => Ok(Value::Scalar(None)),
            (16..=31, _)
                if width <= 4
                    && (!(20..24).contains(&offset) || width >= 2) =>
            {
                Ok(Value::Scalar(None))
            }
            _ => Err(reject(pc, "reuseport context field access")),
        };
    }
    if profile.program_type == 22 {
        if write {
            return Err(reject(pc, "flow context write"));
        }
        return match (offset, width) {
            (76, 4) if !signed => Ok(Value::Packet {
                metadata: false,
                offset: 0,
                range: 0,
            }),
            (80, 4) if !signed => Ok(Value::PacketEnd),
            (144, 8) => Ok(Value::Memory(memory::Region {
                bounds: Allocation {
                    identity: 0,
                    nullable: false,
                    size: 56,
                    fixed: 0,
                    offset: Number::constant(0),
                },
                read_only: false,
                untrusted: false,
                rcu: false,
                fixed_only: true,
                reference: None,
                dynptr: None,
                local_type: None,
            })),
            _ => Err(reject(pc, "flow context field access")),
        };
    }
    if profile.program_type == 32 {
        if write || width != 8 || offset >= 16 {
            return Err(reject(pc, "netfilter context field access"));
        }
        let types = kernel
            .ok_or_else(|| unsupported(pc, "netfilter context metadata"))?
            .types;
        let context = types
            .context_type(32)
            .map_err(|error| btf::type_error(pc, error))?;
        let kernel_types::Access::Pointer { target, .. } = types
            .access(context, offset.to_i64(), width)
            .map_err(|error| btf::type_error(pc, error))?
        else {
            return Err(reject(pc, "netfilter context pointer field"));
        };
        return Ok(Value::Kernel(KernelPointer {
            owner: KernelOwner::Program,
            target,
            offset: 0,
            variable: Number::constant(0),
            nullable: false,
            borrowed: true,
            trusted: Some(true),
            untrusted: false,
            rcu: false,
            reference: None,
            null_releases: false,
            identity: pc << 4,
        }));
    }
    if profile.program_type == 23 {
        if offset + width > 8
            || width > 4
            || write && (offset != 4 || width != 4)
        {
            return Err(reject(pc, "sysctl context field access"));
        }
        return Ok(Value::Scalar(None));
    }
    if profile.program_type == 25 {
        if offset >= 40 || offset == 36 && attach_type != 21 {
            return Err(reject(pc, "socket option context field access"));
        }
        if write {
            if width != 4
                || !match offset {
                    24 | 28 => attach_type == 22,
                    32 => true,
                    36 => attach_type == 21,
                    _ => false,
                }
            {
                return Err(reject(pc, "socket option context write"));
            }
            return Ok(Value::Scalar(None));
        }
        return match (offset, width) {
            (0, 8) => Ok(Value::Socket {
                identity: 0,
                nullable: false,
                common: false,
                tcp: false,
                xdp: false,
                reference: None,
                null_releases: false,
            }),
            (8, 8) => Ok(Value::Packet {
                metadata: false,
                offset: 0,
                range: 0,
            }),
            (16, 8) => Ok(Value::PacketEnd),
            (24..=36, 4) => Ok(Value::Scalar(None)),
            _ => Err(reject(pc, "socket option context field width")),
        };
    }
    if profile.program_type == 31 {
        if offset >= u16::MAX.to_usize() {
            return Err(reject(pc, "syscall context bounds"));
        }
        state.syscall_access = state
            .syscall_access
            .max((offset + width).to_u64().low_half());
        return Ok(Value::Scalar(None));
    }
    if profile.program_type == 16 {
        if write {
            return Err(reject(pc, "stream message context write"));
        }
        return match (offset, width) {
            (0, 8) => Ok(Value::Packet {
                metadata: false,
                offset: 0,
                range: 0,
            }),
            (8, 8) => Ok(Value::PacketEnd),
            (72, 8) => Ok(Value::Socket {
                identity: 0,
                nullable: false,
                common: false,
                tcp: false,
                xdp: false,
                reference: None,
                null_releases: false,
            }),
            (16..=68, 4) => Ok(Value::Scalar(None)),
            _ => Err(reject(pc, "stream message context field")),
        };
    }
    if profile.program_type == 2 {
        let extent = match abi {
            Some(ContextAbi::X86_64) => 21 * 8,
            None => return Err(unsupported(pc, "register context ABI")),
        };
        if offset + width > extent {
            return Err(reject(pc, "probe register context bounds"));
        }
        return Ok(Value::Scalar(None));
    }
    if profile.program_type == 5 {
        let word = match abi {
            Some(ContextAbi::X86_64) => 8,
            None => core::mem::size_of::<usize>(),
        };
        if write || offset < word || offset >= 8192 {
            return Err(reject(pc, "tracepoint context access"));
        }
        return Ok(Value::Scalar(None));
    }
    if matches!(profile.program_type, 17 | 24) {
        if write || offset >= 12 * 8 {
            return Err(reject(pc, "raw tracepoint context access"));
        }
        if profile.program_type == 24 && offset == 0 {
            if width != 8 {
                return Err(reject(pc, "writable tracepoint buffer width"));
            }
            return Ok(Value::TraceBuffer {
                fixed: 0,
                offset: Number::constant(0),
            });
        }
        return Ok(Value::Scalar(None));
    }
    if profile.program_type == 7 {
        let registers = match abi {
            Some(ContextAbi::X86_64) => 21 * 8,
            None => return Err(unsupported(pc, "performance context ABI")),
        };
        if write || offset >= registers + 16 || offset < registers && width != 8
        {
            return Err(reject(pc, "performance context field access"));
        }
        return Ok(Value::Scalar(None));
    }
    if profile.program_type == 30 {
        if write {
            return Err(reject(pc, "socket lookup context write"));
        }
        let allowed = match offset {
            0 if width == 8 => {
                return Ok(Value::Socket {
                    identity: 0,
                    nullable: true,
                    common: false,
                    tcp: false,
                    xdp: false,
                    reference: None,
                    null_releases: false,
                });
            }
            8..=35 | 40..=67 => width <= 4,
            36..=37 => width <= 2 || offset == 36 && width == 4,
            38..=39 if width <= 2 => return Ok(Value::Scalar(Some(0))),
            _ => false,
        };
        if !allowed {
            return Err(reject(pc, "socket lookup context field"));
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
                return Ok(Value::Socket {
                    identity: 0,
                    nullable: false,
                    common: false,
                    tcp: false,
                    xdp: false,
                    reference: None,
                    null_releases: false,
                });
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
                range: 0,
            },
            4 => Value::PacketEnd,
            8 => Value::Packet {
                metadata: true,
                offset: 0,
                range: 0,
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
    } else if matches!(profile.program_type, 10 | 11 | 12 | 19) {
        if (72..76).contains(&offset)
            || (88..144).contains(&offset)
            || (152..164).contains(&offset)
            || (184..192).contains(&offset)
            || write && !control && !matches!(offset, 8 | 32)
        {
            return Err(reject(pc, "lightweight tunnel context access policy"));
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
                range: 0,
            },
            80 => Value::PacketEnd,
            _ => Value::Packet {
                metadata: true,
                offset: 0,
                range: 0,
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
            return Ok(Value::Socket {
                identity: 0,
                nullable: true,
                common: true,
                tcp: false,
                xdp: false,
                reference: None,
                null_releases: false,
            });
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

fn packet_condition(a: Value, b: Value, i: Instruction) -> Option<bool> {
    if i.code & 7 != 5 || i.code & 8 == 0 {
        return None;
    }
    let (pointer, reversed) = if b == Value::PacketEnd {
        (a, false)
    } else if a == Value::PacketEnd {
        (b, true)
    } else {
        return None;
    };
    let (metadata, _, range, _, _) = pointer.packet_address()?;
    if metadata {
        return None;
    }
    let op = match (i.code & 0xf0, reversed) {
        (0x20, true) => 0xa0,
        (0x30, true) => 0xb0,
        (0xa0, true) => 0x20,
        (0xb0, true) => 0x30,
        (op, _) => op,
    };
    match op {
        0x20 | 0xb0 if range == -2 => Some(op == 0x20),
        0x30 | 0xa0 if range == -2 || range == -1 => Some(op == 0x30),
        _ => None,
    }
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
    let pair = |pointer: Value, end: Value| {
        let (metadata, offset, _, variable, identity) =
            pointer.packet_address()?;
        let valid = if metadata {
            matches!(
                end,
                Value::Packet {
                    metadata: false,
                    offset: 0,
                    ..
                }
            )
        } else {
            end == Value::PacketEnd
        };
        valid.then_some((metadata, offset, variable, identity))
    };
    let (metadata, offset, variable, identity, reversed) =
        if let Some((metadata, offset, variable, identity)) = pair(a, b) {
            (metadata, offset, variable, identity, false)
        } else if let Some((metadata, offset, variable, identity)) = pair(b, a)
        {
            (metadata, offset, variable, identity, true)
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
    let (longer, shorter) = if longer_taken {
        (taken, fallthrough)
    } else {
        (fallthrough, taken)
    };
    if (0..=65535).contains(&offset)
        && !(offset == 0 && strict)
        && variable.hi <= 65535
        && variable.hi + offset.cast_unsigned() <= 65535
    {
        let bound =
            offset.cast_unsigned().low_half().cast_signed() + i32::from(strict);
        let widen = |value: &mut Value| {
            if value.packet_address().is_some_and(|(kind, _, _, _, id)| {
                kind == metadata && id == identity
            }) {
                match value {
                    Value::Packet { range, .. }
                    | Value::PacketVariable { range, .. } => {
                        *range = (*range).max(bound)
                    }
                    _ => {}
                };
            }
        };
        for value in &mut longer.regs {
            widen(value);
        }
        for frame in &mut longer.frames {
            for value in &mut frame.saved {
                widen(value);
            }
            for value in frame.spills.values_mut() {
                widen(value);
            }
        }
    }
    if !metadata
        && let Value::Packet { range, .. } | Value::PacketVariable { range, .. } =
            &mut shorter.regs[if reversed { i.src } else { i.dst }]
    {
        *range = if strict { -1 } else { -2 };
    }
    true
}

fn call_order(
    calls: &[Vec<usize>],
    starts: &[usize],
) -> Result<Vec<usize>, Box<Decision>> {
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

fn map_range_access(
    pc: usize,
    address: (&MapInfo, i64, Number),
    width: usize,
    write: bool,
    profile: Profile,
    instruction: Option<(Instruction, Option<Value>)>,
) -> Result<Option<btf::MapField>, Box<Decision>> {
    let (map, fixed, offset) = address;
    if offset.hi >= 1 << 29 {
        return Err(reject(pc, "unbounded map offset"));
    }
    let (lo, hi) = offset.displaced(fixed).signed_bounds();
    let mut byte_profile = profile;
    byte_profile.flags &= !1;
    map_access(pc, map, lo, width, write, byte_profile)?;
    map_access(pc, map, hi, width, write, byte_profile)?;
    let field = btf::map_access(pc, map, fixed, offset, width, instruction)?;
    if (profile.flags & 1 != 0 || map.map_type == 34) && {
        let address = offset.displaced(fixed);
        (address.value | address.mask) & (width.to_u64() - 1) != 0
    } {
        return Err(reject(pc, "strict map memory alignment"));
    }
    Ok(field)
}

fn instruction_table(
    pc: usize,
    map: &MapInfo,
    landing: &[bool],
) -> Result<Vec<usize>, Box<Decision>> {
    match map.frozen {
        Some(true) => {}
        Some(false) => {
            return Err(reject(pc, "instruction table freeze state"));
        }
        None => return Err(unsupported(pc, "instruction table freeze state")),
    }
    let bytes = map
        .contents
        .as_deref()
        .filter(|bytes| bytes.len().to_u64() == u64::from(map.max_entries) * 4)
        .ok_or_else(|| unsupported(pc, "instruction table contents"))?;
    let mut targets = Vec::new();
    for entry in bytes.as_chunks::<4>().0 {
        let destination = (u32::from_le_bytes(*entry)).to_usize();
        if !landing.get(destination).copied().unwrap_or(false) {
            return Err(reject(pc, "instruction table target"));
        }
        targets.push(destination);
    }
    if targets.is_empty() {
        return Err(reject(pc, "empty instruction table"));
    }
    Ok(targets)
}

fn map_access(
    pc: usize,
    map: &MapInfo,
    offset: i64,
    width: usize,
    write: bool,
    profile: Profile,
) -> Result<(), Box<Decision>> {
    let forbidden = if write { 1 << 7 } else { 1 << 8 };
    if map.flags & forbidden != 0 || (write && map.map_type == 34) {
        return Err(reject(pc, "map access permission"));
    }
    let size = if map.map_type == 34 {
        u64::from(map.max_entries) * 8
    } else {
        u64::from(map.value_size)
    };
    if offset < 0 || offset.cast_unsigned() + width.to_u64() > size {
        return Err(reject(pc, "map value access bounds"));
    }
    if profile.flags & 1 != 0 && !offset.to_usize().is_multiple_of(width) {
        return Err(reject(pc, "strict map memory alignment"));
    }
    Ok(())
}

fn atomic(
    state: &mut State,
    i: Instruction,
    inputs: Inputs<'_>,
    stack_depths: &mut [usize],
    maps: Option<&[MapInfo]>,
    identity: usize,
    attach: u32,
) -> Result<(), Box<Decision>> {
    let Inputs {
        profile, kernel, ..
    } = inputs;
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
    if base == Value::Arena {
        if matches!(i.imm, 0x41 | 0x51 | 0xa1) {
            return Err(reject(pc, "arena JIT atomic operation"));
        }
        if i.imm & 1 != 0 {
            let width = if i.code & 0x18 == 0 { 4 } else { 8 };
            state.regs[if i.imm == 0xf1 { 0 } else { i.src }] =
                Value::numeric(Number::loaded(width, false), identity);
        }
        return Ok(());
    }
    if let Value::Ring(allocation) = base {
        let width = if i.code & 0x18 == 0 { 4 } else { 8 };
        allocation.access(pc, i64::from(i.off), width, true)?;
        if i.imm & 1 != 0 {
            state.regs[if i.imm == 0xf1 { 0 } else { i.src }] =
                Value::numeric(Number::loaded(width, false), identity);
        }
        return Ok(());
    }
    if let Value::Buffer(buffer) = base {
        let width = if i.code & 0x18 == 0 { 4 } else { 8 };
        buffer.access(state, i64::from(i.off), width, true, true)?;
        if i.imm & 1 != 0 {
            state.regs[if i.imm == 0xf1 { 0 } else { i.src }] =
                Value::numeric(Number::loaded(width, false), identity);
        }
        return Ok(());
    }
    if let Value::Memory(region) = base {
        if region.local_type.is_some() && !profile.privileged {
            return Err(reject(pc, "local object access capability"));
        }
        let width = if i.code & 0x18 == 0 { 4 } else { 8 };
        region.access(state, i64::from(i.off), width, true, true)?;
        if i.imm & 1 != 0 {
            state.regs[if i.imm == 0xf1 { 0 } else { i.src }] =
                Value::numeric(Number::loaded(width, false), identity);
        }
        return Ok(());
    }
    if let Value::Kernel(pointer) = base {
        let width = if i.code & 0x18 == 0 { 4 } else { 8 };
        let offset = pointer
            .offset
            .checked_add(i64::from(i.off))
            .ok_or_else(|| reject(pc, "atomic kernel pointer offset"))?;
        if offset.rem_euclid(width.to_i64()) != 0 {
            return Err(reject(pc, "atomic kernel pointer alignment"));
        }
        tracing::write(
            pc,
            pointer,
            offset,
            width,
            Inputs {
                maps: maps.unwrap_or_default(),
                ..inputs
            },
            attach,
        )?;
        let types =
            pointer
                .owner
                .catalog(pc, maps.unwrap_or_default(), kernel)?;
        if !matches!(
            types
                .access(pointer.target, offset, width)
                .map_err(|error| btf::type_error(pc, error))?,
            kernel_types::Access::Scalar
        ) {
            return Err(reject(pc, "atomic kernel scalar field"));
        }
        if i.imm & 1 != 0 {
            state.regs[if i.imm == 0xf1 { 0 } else { i.src }] =
                Value::numeric(Number::loaded(width, false), identity);
        }
        return Ok(());
    }
    if let Some((map, fixed, offset)) = base.map_address() {
        let fixed = fixed
            .checked_add(i64::from(i.off))
            .ok_or_else(|| reject(pc, "map offset overflow"))?;
        let width = if i.code & 0x18 == 0 { 4 } else { 8 };
        let map = &maps.unwrap()[map];
        map_range_access(
            pc,
            (map, fixed, offset),
            width,
            false,
            profile,
            None,
        )?;
        map_range_access(pc, (map, fixed, offset), width, true, profile, None)?;
        let address = offset.displaced(fixed);
        if (address.value | address.mask) & (width.to_u64() - 1) != 0 {
            return Err(reject(pc, "atomic map alignment"));
        }
        if i.imm & 1 != 0 {
            state.regs[if i.imm == 0xf1 { 0 } else { i.src }] =
                Value::numeric(Number::loaded(width, false), identity);
        }
        return Ok(());
    }
    let (frame_index, offset) = match base {
        Value::StackRange { .. } => {
            return Err(unsupported(pc, "variable stack atomic access"));
        }
        Value::Stack { frame, offset } => (
            frame,
            offset
                .checked_add(i64::from(i.off))
                .ok_or_else(|| reject(pc, "stack offset overflow"))?,
        ),
        Value::Context(_) => return Err(reject(pc, "atomic context access")),
        Value::Map(_) | Value::InnerMap { .. } | Value::MapElement { .. } => {
            return Err(unsupported(pc, "atomic map access"));
        }
        _ => return Err(reject(pc, "scalar memory address")),
    };
    let width = if i.code & 0x18 == 0 { 4 } else { 8 };
    if offset < -512 || offset > -width.to_i64() {
        return Err(reject(pc, "stack access bounds"));
    }
    let start = (512 + offset).to_usize();
    let end = start + width;
    if !start.is_multiple_of(width) {
        return Err(reject(pc, "atomic memory alignment"));
    }
    let frame = state
        .frames
        .get_mut(frame_index)
        .ok_or_else(|| reject(pc, "expired stack frame"))?;
    stack_depths[frame.function] =
        stack_depths[frame.function].max((-offset).to_usize());
    frame.allocated_stack =
        frame.allocated_stack.max((-offset).to_usize()).div_ceil(8) * 8;
    if !profile.privileged && frame.stack[start..end].contains(&257) {
        return Err(reject(pc, "uninitialized stack"));
    }
    if frame.stack[start..end]
        .iter()
        .any(|&byte| byte >= irq::SLOT)
    {
        return Err(reject(pc, "opaque stack atomic access"));
    }
    if frame
        .spills
        .iter()
        .any(|(&p, v)| p < end && p + 8 > start && v.scalar().is_none())
    {
        if width != 8 {
            return Err(reject(pc, "partial pointer spill read"));
        }
        if !profile.privileged {
            return Err(reject(pc, "atomic pointer spill leakage"));
        }
    }
    let old_value = (width == 8)
        .then(|| frame.spills.get(&start).copied())
        .flatten();
    let source = source.scalar().flatten();
    let expected = expected.and_then(|v| v.scalar().flatten());
    let old = frame.stack[start..end].iter().all(|&b| b < 256).then(|| {
        frame.stack[start..end]
            .iter()
            .enumerate()
            .fold(0u64, |v, (n, &b)| v | (u64::from(b) << (n * 8)))
    });
    let truncate = |value: u64| {
        if width == 4 {
            u64::from(value.low_half())
        } else {
            value
        }
    };
    let source = source.map(truncate);
    let updated = match i.imm {
        0xe1 => source,
        0xf1 => match (old, expected.map(truncate)) {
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
    frame
        .scalar_slots
        .retain(|&p, _| p >= end || p + 8 <= start);
    frame.zero_bytes[start..end].fill(false);
    for index in 0..width {
        frame.stack[start + index] = updated
            .map_or(256, |v| (v >> (index * 8)).low_half().low_half() & 255);
    }
    if i.imm & 1 != 0 {
        state.regs[if i.imm == 0xf1 { 0 } else { i.src }] = old_value
            .unwrap_or_else(|| {
                old.map_or_else(
                    || Value::numeric(Number::loaded(width, false), identity),
                    |value| Value::Scalar(Some(value)),
                )
            });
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
        u64::from(a.low_half())
    };
    let b = if wide { b } else { u64::from(b.low_half()) };
    let v = match op {
        0 => a.wrapping_add(b),
        0x10 => a.wrapping_sub(b),
        0x20 => a.wrapping_mul(b),
        0x30 if b == 0 => 0,
        0x30 if i.off == 1 => {
            if wide {
                a.to_i64().wrapping_div(b.cast_signed()).cast_unsigned()
            } else {
                u64::from(
                    (a.low_half()
                        .cast_signed()
                        .wrapping_div(b.low_half().cast_signed()))
                    .cast_unsigned(),
                )
            }
        }
        0x30 => a / b,
        0x40 => a | b,
        0x50 => a & b,
        0x60 => a.wrapping_shl((b % bits).low_half()),
        0x70 => a.wrapping_shr((b % bits).low_half()),
        0x80 => a.wrapping_neg(),
        0x90 if b == 0 => a,
        0x90 if i.off == 1 => {
            if wide {
                a.to_i64().wrapping_rem(b.cast_signed()).cast_unsigned()
            } else {
                u64::from(
                    (a.low_half()
                        .cast_signed()
                        .wrapping_rem(b.low_half().cast_signed()))
                    .cast_unsigned(),
                )
            }
        }
        0x90 => a % b,
        0xa0 => a ^ b,
        0xc0 => {
            if wide {
                (a.to_i64() >> (b % bits).low_half()).cast_unsigned()
            } else {
                u64::from(
                    (a.low_half().cast_signed() >> (b % bits).low_half())
                        .cast_unsigned(),
                )
            }
        }
        0xd0 => {
            let swap = wide || i.code & 8 != 0;
            match i.imm {
                16 => {
                    if swap {
                        u64::from(a.low_half().low_half().swap_bytes())
                    } else {
                        u64::from(a.low_half().low_half())
                    }
                }
                32 => {
                    if swap {
                        u64::from(a.low_half().swap_bytes())
                    } else {
                        u64::from(a.low_half())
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
        u64::from(v.low_half())
    }
}
fn compare(a: u64, b: u64, i: Instruction) -> bool {
    let wide = i.code & 7 == 5;
    let a = if wide { a } else { u64::from(a.low_half()) };
    let b = if wide { b } else { u64::from(b.low_half()) };
    let sa = if wide {
        a.cast_signed()
    } else {
        i64::from(a.low_half().cast_signed())
    };
    let sb = if wide {
        b.cast_signed()
    } else {
        i64::from(b.low_half().cast_signed())
    };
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
