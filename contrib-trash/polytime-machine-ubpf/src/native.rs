//! Native lowering of canonical BPF words inside the Polytime machine.
//!
//! The lowering groups straight-line arithmetic into IR spans. Calls and
//! returns use a bounded BPF frame array, while ordinary arithmetic, memory
//! operations, and branches execute as CPU instructions. Helper dispatch stays
//! indirect so an owner replaces its helper table between invocations.
//!
//! This path executes the trusted Legacy profile. The Safe profile retains
//! its provenance-aware interpreter. Calling native code requires the owner
//! to establish the validity of every guest address and helper operation.

pub mod arena;
mod callback;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod dynptr;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod flow;
#[cfg(target_os = "linux")]
pub mod linux;
pub mod maps;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod network;
pub mod objects;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod perf;
pub mod ring;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod skb;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod sockets;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod strings;
pub mod tail;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod tunnel;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod xdp;

use crate::{
    ExecutionProfile,
    run::{self, Atomic, HostCallSource, Order, Shape, TransferDistance},
};
use core::{ffi::c_void, mem::offset_of, ptr::NonNull};
use cranelift_codegen::{
    Context,
    control::ControlPlane,
    ir::{
        AbiParam, AtomicRmwOp, Block, Function, InstBuilder, MemFlagsData as MemFlags,
        Signature, Type, Value, condcodes::IntCC, types,
    },
    isa::{self, CallConv, TargetFrontendConfig},
    settings::{self, Configurable},
};
use cranelift_frontend::{
    FunctionBuilder, FunctionBuilderContext, Switch, Variable,
};
use polytime_machine_ebpf::{Insn, consts::*};
use std::{
    collections::{BTreeMap, BTreeSet},
    format,
    io::Read,
    string::{String, ToString},
    vec,
    vec::Vec,
};

/// A trusted helper receives its owner, ordinal, five arguments, and a status
/// cell. A nonzero status ends the whole BPF invocation.
pub type NativeHelper =
    unsafe extern "C" fn(*mut c_void, u32, *const u64, *mut u32) -> u64;

pub use crate::consts::native::MAX_INSTRUCTIONS;

/// Byte offsets in the invocation memory for a linear Linux packet.
#[derive(Copy, Clone, Debug)]
pub struct PacketBounds {
    pub start: usize,
    pub data: usize,
    pub network: usize,
    pub link: Option<usize>,
    pub end: usize,
}

/// Invocation-owned geometry that synchronous packet helpers replace.
#[repr(C)]
pub struct PacketGeometry {
    words: [u64; 6],
    memory_length: usize,
}

impl PacketGeometry {
    pub fn new(
        memory_length: usize,
        packet: Option<PacketBounds>,
    ) -> Result<Self, String> {
        let mut geometry = Self {
            words: [0; 6],
            memory_length,
        };
        geometry.update(packet)?;
        Ok(geometry)
    }

    pub fn update(
        &mut self,
        packet: Option<PacketBounds>,
    ) -> Result<(), String> {
        self.words = if let Some(packet) = packet {
            if packet.start > packet.end
                || packet.end > self.memory_length
                || !(packet.start..=packet.end).contains(&packet.data)
                || !(packet.start..=packet.end).contains(&packet.network)
                || packet.link.is_some_and(|link| {
                    !(packet.start..=packet.end).contains(&link)
                })
            {
                return Err("packet geometry extent".into());
            }
            [
                1,
                packet.start as u64,
                packet.data as u64,
                packet.network as u64,
                packet.link.map_or(u64::MAX, |link| link as u64),
                packet.end as u64,
            ]
        } else {
            [0; 6]
        };
        Ok(())
    }
}

#[derive(Copy, Clone, Debug)]
pub struct FieldLoad {
    pub instruction: usize,
    pub offset: i16,
    pub width: u32,
    pub shift: u8,
    pub minus_one: Option<u64>,
}

/// Compilation choices shared by a native image and its invocation entry.
#[derive(Clone, Debug)]
pub struct NativeOptions {
    pub context_offset: usize,
    pub context_address: Option<u64>,
    pub stack_top: Option<u64>,
    pub null_context: bool,
    pub frame_bytes: u32,
    /// Per-function frame sizes indexed by entry instruction.
    pub frames: Vec<(usize, u32)>,
    pub call_depth: usize,
    pub blind_constants: bool,
    /// Physical integer-register selection order; zero uses the ordinary
    /// order.
    pub register_order: u8,
    pub unwind_helper: Option<u32>,
    /// An admitted helper namespace, or a dynamically checked dispatcher.
    pub helpers: Option<Vec<u32>>,
    pub defer_missing_helpers: bool,
    /// Linux pseudo-function operands and synchronous loop callbacks.
    pub linux_callbacks: bool,
    /// Explicit timer delivery inputs at native helper boundaries.
    pub linux_timer_interrupts: bool,
    pub linux_tail_calls: bool,
    /// Call sites selected by independent Linux admission for loop inlining.
    /// Linux applies a full-register bound there and the helper's u32 ABI at
    /// other sites.
    pub linux_loop_inline: Vec<usize>,
    pub linux_kernel_loads: Vec<usize>,
    pub linux_arena_accesses: Vec<usize>,
    pub linux_arena_start: Option<u64>,
    pub kernel_memory_ranges: Option<Vec<(usize, usize)>>,
    pub kernel_address_ranges: Option<Vec<(u64, usize, usize)>>,
    /// Full-width pointer values exposed by Linux through 32-bit context
    /// fields. Offsets are relative to the invocation's context. Their
    /// pointees use the same address mapping as captured kernel objects.
    pub linux_context_pointers: Vec<(usize, u64)>,
    pub linux_context_loads: Vec<usize>,
    pub linux_field_loads: Vec<FieldLoad>,
    pub context_memory_ranges: Option<Vec<(usize, usize)>>,
    /// Admitted kernel-call sites mapped to invocation dispatcher ordinals.
    pub linux_kernel_calls: Vec<(usize, u32)>,
}
impl Default for NativeOptions {
    fn default() -> Self {
        Self {
            context_offset: 0,
            context_address: None,
            stack_top: None,
            null_context: false,
            frame_bytes: 256,
            frames: Vec::new(),
            call_depth: 8,
            blind_constants: false,
            register_order: 0,
            unwind_helper: None,
            helpers: None,
            defer_missing_helpers: false,
            linux_callbacks: false,
            linux_timer_interrupts: false,
            linux_tail_calls: false,
            linux_loop_inline: Vec::new(),
            linux_kernel_loads: Vec::new(),
            linux_arena_accesses: Vec::new(),
            linux_arena_start: None,
            kernel_memory_ranges: None,
            kernel_address_ranges: None,
            linux_context_pointers: Vec::new(),
            linux_context_loads: Vec::new(),
            linux_field_loads: Vec::new(),
            context_memory_ranges: None,
            linux_kernel_calls: Vec::new(),
        }
    }
}

/// Invocation-local state; each call owns its BPF frames and helper arguments.
#[repr(C)]
struct Invocation {
    memory: u64,
    length: u64,
    stack: u64,
    stack_length: u64,
    helper: u64,
    owner: *mut c_void,
    nonce: u64,
    fuel: u64,
    tail_target: *const tail::Target,
    tail_calls: u64,
    callback: u64,
    status: u32,
    packet: *const PacketGeometry,
    arguments: [u64; 5],
    interrupt: [u64; 6],
    frames: [[u64; 10]; 32],
}

/// A native return and its execution status. Status 0 denotes normal return,
/// 1 exhausted fuel, 2 exhausted call frames, 3 exhausted BPF stack,
/// 4 an unavailable helper or effect, 5 an invalid memory access, and other
/// values a helper-selected failure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct NativeOutcome {
    pub value: u64,
    pub status: u32,
}

#[derive(Copy, Clone, Debug)]
pub struct CallbackEntry {
    pub token: u64,
    pub arguments: [u64; 5],
}

/// Immutable CPU code together with its immediate blinding key.
pub struct NativeImage {
    code: Vec<u8>,
    nonce: u64,
    pub(super) stack_top: Option<u64>,
    callbacks: Vec<u64>,
}
impl NativeImage {
    pub fn compile(
        words: &[Insn],
        profile: ExecutionProfile,
        options: &NativeOptions,
    ) -> Result<Self, String> {
        if profile != ExecutionProfile::Legacy {
            return Err(
                "native compilation requires the Legacy execution profile"
                    .into(),
            );
        }
        if words.len() > MAX_INSTRUCTIONS {
            return Err(format!(
                "too many instructions (max {MAX_INSTRUCTIONS})"
            ));
        }
        if words.is_empty()
            || options.call_depth > 32
            || !options.frame_bytes.is_multiple_of(16)
            || options.frames.iter().any(|(_, bytes)| bytes % 16 != 0)
        {
            return Err(
                "native image dimensions or frame alignment are invalid".into(),
            );
        }
        let mut pointer_offsets = std::collections::BTreeSet::new();
        if options
            .stack_top
            .is_some_and(|top| top == 0 || !top.is_multiple_of(8))
        {
            return Err("native stack address binding".into());
        }
        if options
            .context_address
            .is_some_and(|address| address == 0 || options.null_context)
        {
            return Err("native context address binding".into());
        }
        for &(offset, _) in &options.linux_context_pointers {
            if offset % 4 != 0
                || options
                    .context_offset
                    .checked_add(offset)
                    .and_then(|offset| offset.checked_add(4))
                    .is_none_or(|end| end > i64::MAX as usize)
                || !pointer_offsets.insert(offset)
            {
                return Err(
                    "Linux context pointer field extent or overlap".into()
                );
            }
        }
        let mut nonce = 0u64;
        if options.blind_constants {
            let mut bytes = [0; 8];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut bytes))
                .map_err(|e| e.to_string())?;
            nonce = u64::from_ne_bytes(bytes);
        }
        let mut flags = settings::builder();
        flags.set("opt_level", "speed").map_err(|e| e.to_string())?;
        flags.set("is_pic", "true").map_err(|e| e.to_string())?;
        flags
            .set(
                "regalloc_integer_order",
                &options.register_order.to_string(),
            )
            .map_err(|e| e.to_string())?;
        flags
            .set("regalloc_checker", "true")
            .map_err(|e| e.to_string())?;
        flags
            .set("enable_probestack", "false")
            .map_err(|e| e.to_string())?;
        let isa = isa::lookup_by_name("x86_64-unknown-linux-gnu")
            .map_err(|e| e.to_string())?
            .finish(settings::Flags::new(flags))
            .map_err(|e| e.to_string())?;
        let mut signature = Signature::new(CallConv::SystemV);
        signature.params.push(AbiParam::new(types::I64));
        signature.returns.push(AbiParam::new(types::I64));
        let mut function = Function::new();
        function.signature = signature;
        let mut context = FunctionBuilderContext::new();
        lower(words, options, nonce, &mut function, &mut context, isa.frontend_config())?;
        let mut context = Context::for_function(function);
        let compiled = context
            .compile(&*isa, &mut ControlPlane::default())
            .map_err(|e| format!("{e:?}"))?;
        if !compiled.buffer.relocs().is_empty() {
            return Err("native image requires an external relocation".into());
        }
        Ok(Self {
            code: compiled.code_buffer().to_vec(),
            nonce,
            stack_top: options.stack_top,
            callbacks: words
                .iter()
                .enumerate()
                .filter_map(|(pc, word)| {
                    (options.linux_callbacks
                        && word.opcode == 0x18
                        && word.source() == 4)
                        .then(|| {
                            (pc as i64 + 2 + i64::from(word.immediate)) as u64
                        })
                })
                .collect(),
        })
    }

    pub fn has_callback(&self, token: u64) -> bool {
        self.callbacks.contains(&token)
    }

    /// Position-independent CPU code with the invocation ABI of this module.
    pub fn code(&self) -> &[u8] {
        &self.code
    }

    pub fn executable(&self) -> Result<Executable, String> {
        Executable::new(&self.code)
    }

    /// Enters a copy of this image, including a copy embedded in another ABI
    /// entry. `fuel` bounds the number of BPF instructions executed.
    ///
    /// # Safety
    /// `entry` must hold the complete, unchanged code of this image in live
    /// executable memory. The caller establishes valid memory addresses,
    /// lifetimes, aliasing, atomic alignment, and race freedom for every BPF
    /// access and helper. `owner` follows the helper's lifetime requirements.
    /// The guest's accesses stay disjoint from invocation metadata and code.
    pub unsafe fn execute_at(
        &self,
        entry: *const u8,
        memory: &mut [u8],
        stack: &mut [u8],
        helper: Option<NativeHelper>,
        owner: *mut c_void,
        fuel: u64,
    ) -> NativeOutcome {
        // SAFETY: The caller supplies the invocation preconditions.
        unsafe {
            self.execute_packet_at(
                entry, memory, stack, helper, owner, fuel, None,
            )
        }
    }

    /// Enters the image with an explicit linear packet extent and headers.
    ///
    /// # Safety
    /// The caller meets `execute_at`'s requirements and keeps packet geometry
    /// stable throughout the invocation, including across helper calls.
    pub unsafe fn execute_packet_at(
        &self,
        entry: *const u8,
        memory: &mut [u8],
        stack: &mut [u8],
        helper: Option<NativeHelper>,
        owner: *mut c_void,
        fuel: u64,
        packet: Option<PacketBounds>,
    ) -> NativeOutcome {
        let Ok(packet) = PacketGeometry::new(memory.len(), packet) else {
            return NativeOutcome {
                value: 0,
                status: 5,
            };
        };
        // SAFETY: This local geometry stays live for the synchronous entry.
        unsafe {
            self.execute_packet_geometry_at(
                entry, memory, stack, helper, owner, fuel, &packet,
            )
        }
    }

    /// # Safety
    /// The caller meets execute_at's requirements. Packet points to a live
    /// PacketGeometry, disjoint from guest-accessible storage. Synchronous
    /// helpers update it through its public API; concurrent access is
    /// excluded and the allocation remains at the same address until return.
    pub unsafe fn execute_packet_geometry_at(
        &self,
        entry: *const u8,
        memory: &mut [u8],
        stack: &mut [u8],
        helper: Option<NativeHelper>,
        owner: *mut c_void,
        fuel: u64,
        packet: *const PacketGeometry,
    ) -> NativeOutcome {
        unsafe {
            self.execute_selected_at(
                entry, memory, stack, helper, owner, fuel, packet, None,
            )
        }
    }

    /// # Safety
    /// The caller supplies execute_packet_geometry_at's memory ownership.
    /// Callback arguments designate the admitted function's live objects.
    pub unsafe fn execute_selected_at(
        &self,
        entry: *const u8,
        memory: &mut [u8],
        stack: &mut [u8],
        helper: Option<NativeHelper>,
        owner: *mut c_void,
        fuel: u64,
        packet: *const PacketGeometry,
        callback: Option<CallbackEntry>,
    ) -> NativeOutcome {
        if packet.is_null()
            || unsafe { (*packet).memory_length } != memory.len()
            || callback.is_some_and(|call| !self.has_callback(call.token))
        {
            return NativeOutcome {
                value: 0,
                status: 5,
            };
        }
        let mut invocation = Invocation {
            memory: if memory.is_empty() {
                0
            } else {
                memory.as_mut_ptr() as u64
            },
            length: memory.len() as u64,
            stack: stack.as_mut_ptr() as u64,
            stack_length: stack.len() as u64,
            helper: helper.map_or(0, |f| f as usize as u64),
            owner,
            nonce: self.nonce,
            fuel,
            tail_target: core::ptr::null(),
            tail_calls: 0,
            callback: callback.map_or(0, |call| call.token),
            status: 0,
            packet,
            arguments: callback.map_or([0; 5], |call| call.arguments),
            interrupt: [0; 6],
            frames: [[0; 10]; 32],
        };
        let mut entry: unsafe extern "C" fn(*mut Invocation) -> u64 =
            unsafe { core::mem::transmute(entry) };
        let value = loop {
            let value = unsafe { entry(&mut invocation) };
            if invocation.status != 0 || invocation.tail_target.is_null() {
                break value;
            }
            // The trusted tail dispatcher owns this descriptor and its RX
            // image for the whole synchronous invocation.
            let target = unsafe { &*invocation.tail_target };
            invocation.nonce = target.nonce;
            invocation.tail_target = core::ptr::null();
            invocation.tail_calls += 1;
            invocation.callback = 0;
            entry = unsafe { core::mem::transmute(target.entry) };
        };
        NativeOutcome {
            value,
            status: invocation.status,
        }
    }
}

/// An owned Linux mapping whose publication changes RW pages to RX pages.
pub struct Executable {
    address: NonNull<c_void>,
    length: usize,
}
impl Executable {
    pub fn new(code: &[u8]) -> Result<Self, String> {
        if code.is_empty() {
            return Err("empty native code".into());
        }
        let mapping = Self::allocate(code.len())?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                code.as_ptr(),
                mapping.address.as_ptr().cast::<u8>(),
                code.len(),
            );
        }
        mapping.protect(libc::PROT_READ | libc::PROT_EXEC)?;
        Ok(mapping)
    }

    fn allocate(bytes: usize) -> Result<Self, String> {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page <= 0 {
            return Err("host page size unavailable".into());
        }
        let page = page as usize;
        let length = bytes
            .checked_add(page - 1)
            .map(|n| n / page * page)
            .ok_or("native mapping size overflow")?;
        let raw = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                length,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let Some(address) = NonNull::new(raw) else {
            unsafe {
                libc::munmap(raw, length);
            }
            return Err("native mapping returned address zero".into());
        };
        Ok(Self { address, length })
    }

    fn protect(&self, permissions: i32) -> Result<(), String> {
        if unsafe {
            libc::mprotect(self.address.as_ptr(), self.length, permissions)
        } != 0
        {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    }

    pub fn entry(&self) -> *const u8 {
        self.address.as_ptr().cast()
    }
}
impl Drop for Executable {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.address.as_ptr(), self.length);
        }
    }
}

/// Owned instruction storage with host page protection independent of the
/// emitted executable mapping. Borrowing the words keeps their owner alive.
pub struct InstructionImage {
    mapping: Executable,
    count: usize,
}
impl InstructionImage {
    pub fn new(words: &[Insn], read_only: bool) -> Result<Self, String> {
        if words.is_empty() {
            return Err("empty instruction image".into());
        }
        let length = words
            .len()
            .checked_mul(core::mem::size_of::<Insn>())
            .ok_or("instruction image size overflow")?;
        let mapping = Executable::allocate(length)?;
        unsafe {
            core::ptr::copy_nonoverlapping(
                words.as_ptr(),
                mapping.address.as_ptr().cast::<Insn>(),
                words.len(),
            );
        }
        let mut image = Self {
            mapping,
            count: words.len(),
        };
        image.set_read_only(read_only)?;
        Ok(image)
    }

    pub fn words(&self) -> &[Insn] {
        unsafe {
            core::slice::from_raw_parts(
                self.mapping.address.as_ptr().cast::<Insn>(),
                self.count,
            )
        }
    }

    pub fn set_read_only(&mut self, read_only: bool) -> Result<(), String> {
        self.mapping.protect(
            libc::PROT_READ | if read_only { 0 } else { libc::PROT_WRITE },
        )
    }
}

fn integer(bytes: u32) -> Result<Type, String> {
    match bytes {
        1 => Ok(types::I8),
        2 => Ok(types::I16),
        4 => Ok(types::I32),
        8 => Ok(types::I64),
        _ => Err("invalid integer width".into()),
    }
}
fn narrowed(b: &mut FunctionBuilder<'_>, value: Value, ty: Type) -> Value {
    if ty == types::I64 {
        value
    } else {
        b.ins().ireduce(ty, value)
    }
}
fn widened(b: &mut FunctionBuilder<'_>, value: Value, signed: bool) -> Value {
    if b.func.dfg.value_type(value) == types::I64 {
        value
    } else if signed {
        b.ins().sextend(types::I64, value)
    } else {
        b.ins().uextend(types::I64, value)
    }
}
fn load(b: &mut FunctionBuilder<'_>, env: Value, offset: usize) -> Value {
    b.ins()
        .load(types::I64, MemFlags::trusted(), env, offset as i32)
}
fn immediate(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    value: i64,
    nonce: u64,
) -> Value {
    let value = b.ins().iconst(types::I64, (value as u64 ^ nonce) as i64);
    if nonce == 0 {
        value
    } else {
        let key = load(b, env, offset_of!(Invocation, nonce));
        b.ins().bxor(value, key)
    }
}
fn target(
    pc: usize,
    displacement: i64,
    length: usize,
) -> Result<usize, String> {
    let at = pc as i64 + 1 + displacement;
    if at < 0 || at >= length as i64 {
        Err(format!("jump out of bounds at PC {pc}"))
    } else {
        Ok(at as usize)
    }
}
fn guarded(b: &mut FunctionBuilder<'_>, condition: Value, failure: Block) {
    let success = b.create_block();
    b.ins().brif(condition, failure, &[], success, &[]);
    b.switch_to_block(success);
}

fn register_only(shape: Shape) -> bool {
    matches!(
        shape,
        Shape::Operate { .. }
            | Shape::Extend { .. }
            | Shape::Swap { .. }
            | Shape::Wide
    )
}

fn folded(
    shape: Shape,
    word: Insn,
    upper: Option<Insn>,
    constants: &[Option<u64>; 11],
) -> Result<Option<u64>, String> {
    if word.opcode == 0xbf && word.offset == 1 {
        return Ok(None);
    }
    let left = constants[word.destination() as usize];
    let source = constants[word.source() as usize];
    match shape {
        Shape::Operate {
            operation,
            register,
            wide,
            signed,
        } => {
            let left = if operation == OP_MOV { Some(0) } else { left };
            let right = if operation == OP_NEG {
                Some(0)
            } else if register {
                source
            } else {
                Some(word.immediate as i64 as u64)
            };
            match (left, right) {
                (Some(left), Some(right)) => {
                    run::operate(operation, wide, signed, left, right)
                        .map(Some)
                        .map_err(|e| e.to_string())
                }
                _ => Ok(None),
            }
        }
        Shape::Extend { bits, wide } => source
            .map(|v| run::extended(v, bits, wide).map_err(|e| e.to_string()))
            .transpose(),
        Shape::Swap { bits, order } => left
            .map(|v| run::swapped(v, bits, order).map_err(|e| e.to_string()))
            .transpose(),
        Shape::Wide if word.source() == 0 => Ok(Some(
            word.immediate as u32 as u64
                | ((upper.ok_or("incomplete lddw")?.immediate as u32 as u64)
                    << 32),
        )),
        _ => Ok(None),
    }
}

fn materialize_constants(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    nonce: u64,
    regs: &[Variable; 11],
    constants: &[Option<u64>; 11],
    dirty: &mut [bool; 11],
) {
    for r in 0..11 {
        if core::mem::take(&mut dirty[r]) {
            let value = immediate(b, env, constants[r].unwrap() as i64, nonce);
            b.def_var(regs[r], value);
        }
    }
}

fn bounded_address(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    base: Value,
    offset: i16,
    width: u32,
    aligned: bool,
) -> (Value, Value) {
    let address = b.ins().iadd_imm(base, offset as i64);
    let mut inside = b.ins().iconst(types::I8, 0);
    for (base_offset, length_offset) in [
        (
            offset_of!(Invocation, memory),
            offset_of!(Invocation, length),
        ),
        (
            offset_of!(Invocation, stack),
            offset_of!(Invocation, stack_length),
        ),
    ] {
        let start = load(b, env, base_offset);
        let length = load(b, env, length_offset);
        let enough = b.ins().icmp_imm(
            IntCC::UnsignedGreaterThanOrEqual,
            length,
            width as i64,
        );
        let relative = b.ins().isub(address, start);
        let limit = b.ins().iadd_imm(length, -(width as i64));
        let fits =
            b.ins()
                .icmp(IntCC::UnsignedLessThanOrEqual, relative, limit);
        let fits = b.ins().band(enough, fits);
        inside = b.ins().bor(inside, fits);
    }
    if aligned {
        let low = b.ins().band_imm(address, width as i64 - 1);
        let aligned = b.ins().icmp_imm(IntCC::Equal, low, 0);
        inside = b.ins().band(inside, aligned);
    }
    (address, inside)
}

fn memory_address(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    base: Value,
    offset: i16,
    width: u32,
    aligned: bool,
    failure: Block,
) -> Value {
    let (address, inside) =
        bounded_address(b, env, base, offset, width, aligned);
    let outside = b.ins().icmp_imm(IntCC::Equal, inside, 0);
    guarded(b, outside, failure);
    address
}

fn mapped_kernel_address(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    address: Value,
    width: u32,
    addresses: &[(u64, usize, usize)],
) -> (Value, Value) {
    let memory = load(b, env, offset_of!(Invocation, memory));
    let memory_length = load(b, env, offset_of!(Invocation, length));
    let mut mapped = b.ins().iconst(types::I8, 0);
    let mut translated = address;
    for &(original, start, length) in addresses {
        if length < width as usize {
            continue;
        }
        let origin = b.ins().iconst(types::I64, original as i64);
        let relative = b.ins().isub(address, origin);
        let covered = b.ins().icmp_imm(
            IntCC::UnsignedLessThanOrEqual,
            relative,
            (length - width as usize) as i64,
        );
        let allocated = b.ins().icmp_imm(
            IntCC::UnsignedGreaterThanOrEqual,
            memory_length,
            (start + length) as i64,
        );
        let covered = b.ins().band(covered, allocated);
        let position = b.ins().iadd_imm(relative, start as i64);
        let pointer = b.ins().iadd(memory, position);
        translated = b.ins().select(covered, pointer, translated);
        mapped = b.ins().bor(mapped, covered);
    }
    (translated, mapped)
}

pub(super) fn stack_memory_address(
    stack: *mut u8,
    stack_length: usize,
    top: Option<u64>,
    address: u64,
    size: usize,
) -> Option<*mut u8> {
    let base = top?.checked_sub(stack_length as u64)?;
    let offset = usize::try_from(address.checked_sub(base)?).ok()?;
    (offset.checked_add(size)? <= stack_length && !stack.is_null())
        .then_some(stack.wrapping_add(offset))
}

fn aliased_memory_address(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    base: Value,
    offset: i16,
    width: u32,
    aligned: bool,
    stack_top: Option<u64>,
    addresses: Option<&[(u64, usize, usize)]>,
    failure: Block,
) -> Value {
    let addresses = addresses.unwrap_or(&[]);
    if addresses.is_empty() && stack_top.is_none() {
        return memory_address(b, env, base, offset, width, aligned, failure);
    }
    let (address, inside) = bounded_address(b, env, base, offset, width, false);
    let (mut translated, mapped) =
        mapped_kernel_address(b, env, address, width, addresses);
    let mut inside = b.ins().bor(inside, mapped);
    if let Some(top) = stack_top {
        let top = b.ins().iconst(types::I64, top as i64);
        let stack = load(b, env, offset_of!(Invocation, stack));
        let length = load(b, env, offset_of!(Invocation, stack_length));
        let base = b.ins().isub(top, length);
        let relative = b.ins().isub(address, base);
        let limit = b.ins().iadd_imm(length, -(width as i64));
        let fits = b.ins().icmp_imm(
            IntCC::UnsignedGreaterThanOrEqual,
            length,
            width as i64,
        );
        let covered =
            b.ins()
                .icmp(IntCC::UnsignedLessThanOrEqual, relative, limit);
        let covered = b.ins().band(covered, fits);
        let pointer = b.ins().iadd(stack, relative);
        translated = b.ins().select(covered, pointer, translated);
        inside = b.ins().bor(inside, covered);
    }
    if aligned {
        let low = b.ins().bor(address, translated);
        let low = b.ins().band_imm(low, width as i64 - 1);
        let aligned = b.ins().icmp_imm(IntCC::Equal, low, 0);
        inside = b.ins().band(inside, aligned);
    }
    let outside = b.ins().icmp_imm(IntCC::Equal, inside, 0);
    guarded(b, outside, failure);
    translated
}

fn kernel_load(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    base: Value,
    offset: i16,
    shape: (u32, bool),
    ranges: Option<&[(usize, usize)]>,
    addresses: Option<&[(u64, usize, usize)]>,
    missing: Block,
) -> Result<Value, String> {
    let (width, signed) = shape;
    let (mut address, mut inside) =
        bounded_address(b, env, base, offset, width, false);
    let base_present = b.ins().icmp_imm(IntCC::NotEqual, base, 0);
    let address_present = b.ins().icmp_imm(IntCC::NotEqual, address, 0);
    let present = b.ins().band(base_present, address_present);
    inside = b.ins().band(inside, present);
    let offset_fits = if offset < 0 {
        b.ins().icmp_imm(
            IntCC::UnsignedGreaterThanOrEqual,
            base,
            -(offset as i64),
        )
    } else {
        b.ins()
            .icmp(IntCC::UnsignedGreaterThanOrEqual, address, base)
    };
    inside = b.ins().band(inside, offset_fits);
    let last = b.ins().iadd_imm(address, width as i64 - 1);
    let extent_fits =
        b.ins()
            .icmp(IntCC::UnsignedGreaterThanOrEqual, last, address);
    inside = b.ins().band(inside, extent_fits);
    if let Some(ranges) = ranges {
        let memory = load(b, env, offset_of!(Invocation, memory));
        let relative = b.ins().isub(address, memory);
        let mut available = b.ins().iconst(types::I8, 0);
        for &(start, length) in ranges {
            if length < width as usize {
                continue;
            }
            let offset = b.ins().iadd_imm(relative, -(start as i64));
            let covered = b.ins().icmp_imm(
                IntCC::UnsignedLessThanOrEqual,
                offset,
                (length - width as usize) as i64,
            );
            available = b.ins().bor(available, covered);
        }
        let absent = b.ins().icmp_imm(IntCC::Equal, available, 0);
        let uncovered = b.ins().band(inside, absent);
        guarded(b, uncovered, missing);
    }
    if let Some(addresses) = addresses {
        let (translated, mapped) =
            mapped_kernel_address(b, env, address, width, addresses);
        let meaningful = b.ins().band(present, offset_fits);
        let meaningful = b.ins().band(meaningful, extent_fits);
        let mapped = b.ins().band(mapped, meaningful);
        let available = b.ins().bor(inside, mapped);
        let absent = b.ins().icmp_imm(IntCC::Equal, available, 0);
        let unknown = b.ins().band(meaningful, absent);
        guarded(b, unknown, missing);
        address = translated;
        inside = available;
    }
    let read = b.create_block();
    let fault = b.create_block();
    let merge = b.create_block();
    b.append_block_param(merge, types::I64);
    b.ins().brif(inside, read, &[], fault, &[]);
    b.switch_to_block(read);
    let value = b.ins().load(integer(width)?, MemFlags::new(), address, 0);
    let value = widened(b, value, signed);
    b.ins().jump(merge, &[value.into()]);
    b.switch_to_block(fault);
    let zero = b.ins().iconst(types::I64, 0);
    b.ins().jump(merge, &[zero.into()]);
    b.switch_to_block(merge);
    Ok(b.block_params(merge)[0])
}

fn captured_address(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    address: Value,
    width: u32,
    ranges: &[(usize, usize)],
    missing: Block,
) {
    let memory = load(b, env, offset_of!(Invocation, memory));
    let relative = b.ins().isub(address, memory);
    let mut available = b.ins().iconst(types::I8, 0);
    for &(start, length) in ranges {
        if length < width as usize {
            continue;
        }
        let offset = b.ins().iadd_imm(relative, -(start as i64));
        let covered = b.ins().icmp_imm(
            IntCC::UnsignedLessThanOrEqual,
            offset,
            (length - width as usize) as i64,
        );
        available = b.ins().bor(available, covered);
    }
    let absent = b.ins().icmp_imm(IntCC::Equal, available, 0);
    guarded(b, absent, missing);
}

fn lower(
    words: &[Insn],
    options: &NativeOptions,
    nonce: u64,
    function: &mut Function,
    context: &mut FunctionBuilderContext,
    config: TargetFrontendConfig,
) -> Result<(), String> {
    if options.context_offset > i32::MAX as usize
        || options
            .kernel_address_ranges
            .as_ref()
            .is_some_and(|ranges| {
                ranges.iter().enumerate().any(
                    |(index, &(address, start, length))| {
                        length == 0
                            || address.checked_add(length as u64).is_none()
                            || start
                                .checked_add(length)
                                .is_none_or(|end| end > i32::MAX as usize)
                            || ranges[..index].iter().any(
                                |&(other, _, size)| {
                                    (address as u128)
                                        < other as u128 + size as u128
                                        && (other as u128)
                                            < address as u128 + length as u128
                                },
                            )
                    },
                )
            })
        || options
            .kernel_memory_ranges
            .iter()
            .chain(&options.context_memory_ranges)
            .any(|ranges| {
                ranges.iter().any(|&(start, length)| {
                    start
                        .checked_add(length)
                        .is_none_or(|end| end > i32::MAX as usize)
                })
            })
    {
        return Err("native context or kernel storage extent".into());
    }
    let mut kernel_calls = BTreeMap::new();
    for &(site, ordinal) in &options.linux_kernel_calls {
        if words
            .get(site)
            .is_none_or(|word| word.opcode != 0x85 || word.source() != 2)
            || kernel_calls.insert(site, ordinal).is_some()
        {
            return Err("Linux kernel call binding".into());
        }
    }
    let mut shapes = Vec::with_capacity(words.len());
    let mut missing_helpers = vec![false; words.len()];
    let mut continuations = vec![false; words.len()];
    let mut frame_writes = vec![false; words.len()];
    let mut entries = vec![0];
    let mut pc = 0;
    while pc < words.len() {
        let word = words[pc];
        if options.linux_callbacks
            && word.opcode == 0x85
            && word.source() == 0
            && matches!(
                word.immediate as u32,
                maps::ITERATION_KEY | maps::ITERATION_VALUE
            )
        {
            return Err("internal map callback operation".into());
        }
        if word.destination() > 10 {
            return Err(format!("invalid destination register at PC {pc}"));
        }
        if word.source() > 10 {
            return Err(format!("invalid source register at PC {pc}"));
        }
        if word.opcode == 0x85
            && word.source() == 2
            && !kernel_calls.contains_key(&pc)
        {
            return Err(format!("unbound kernel function at PC {pc}"));
        }
        if word.opcode == 0x18
            && word.source() != 0
            && !(options.linux_callbacks && word.source() == 4)
        {
            return Err(format!("invalid source register for LDDW at PC {pc}"));
        }
        let shape = if word.opcode == 0xbf && word.offset == 1 {
            if options.linux_arena_start.is_none()
                || !matches!(word.immediate, 1 | 65536)
            {
                return Err("arena address cast binding".into());
            }
            Shape::Operate {
                operation: OP_MOV,
                register: true,
                wide: true,
                signed: false,
            }
        } else if kernel_calls.contains_key(&pc) {
            Shape::HostCall {
                source: HostCallSource::Immediate,
            }
        } else if options.linux_callbacks
            && word.opcode == 0x18
            && word.source() == 4
        {
            Shape::Wide
        } else {
            run::shape(word).map_err(|_| {
                format!("unknown opcode {:#04x} at PC {pc}", word.opcode)
            })?
        };
        if let Shape::Swap { bits, .. } = shape
            && !matches!(bits, 16 | 32 | 64)
        {
            return Err(format!("invalid endian immediate at PC {pc}"));
        }
        if let Shape::HostCall {
            source: HostCallSource::Immediate,
        } = shape
            && let Some(helpers) = &options.helpers
            && !kernel_calls.contains_key(&pc)
            && !helpers.contains(&(word.immediate as u32))
        {
            if options.defer_missing_helpers {
                missing_helpers[pc] = true;
            } else {
                return Err(format!(
                    "call to nonexistent function {} at PC {pc}",
                    word.immediate as u32
                ));
            }
        }
        let mut wide = false;
        if matches!(shape, Shape::Wide) {
            let upper = words
                .get(pc + 1)
                .filter(|upper| upper.opcode == 0)
                .ok_or_else(|| format!("incomplete lddw at PC {pc}"))?;
            if upper.offset != 0 || upper.registers != 0 {
                return Err(format!(
                    "invalid lddw second half at PC {}",
                    pc + 1
                ));
            }
            continuations[pc + 1] = true;
            wide = true;
        }
        if matches!(shape, Shape::Call)
            || word.opcode == 0x18 && word.source() == 4
        {
            entries.push(target(pc, word.immediate as i64, words.len())?);
        }
        if word.destination() == 10
            && matches!(
                shape,
                Shape::Operate { .. }
                    | Shape::Load { .. }
                    | Shape::Wide
                    | Shape::Extend { .. }
                    | Shape::Swap { .. }
            )
        {
            frame_writes[pc] = true;
        }
        shapes.push(shape);
        if wide {
            shapes.push(Shape::Continuation);
            pc += 1;
        }
        pc += 1;
    }
    entries.sort_unstable();
    entries.dedup();
    for &site in &options.linux_loop_inline {
        if !options.linux_callbacks
            || words.get(site).is_none_or(|word| {
                word.opcode != 0x85
                    || word.source() != 0
                    || word.immediate != 181
            })
        {
            return Err("Linux loop lowering site".into());
        }
    }
    let mut kernel_loads = vec![false; words.len()];
    for &site in &options.linux_kernel_loads {
        if !matches!(shapes.get(site), Some(Shape::Load { .. })) {
            return Err("Linux kernel load site".into());
        }
        kernel_loads[site] = true;
    }
    let mut context_loads = vec![false; words.len()];
    for &site in &options.linux_context_loads {
        if !matches!(shapes.get(site), Some(Shape::Load { .. }))
            || kernel_loads[site]
            || options.context_memory_ranges.is_none()
        {
            return Err("Linux context load binding".into());
        }
        context_loads[site] = true;
    }
    let mut field_loads = vec![None; words.len()];
    for &field in &options.linux_field_loads {
        let site = field.instruction;
        if !matches!(shapes.get(site), Some(Shape::Load { .. }))
            || kernel_loads[site]
            || context_loads[site]
            || !matches!(field.width, 1 | 2 | 4 | 8)
            || field.shift >= 64
            || field.offset < 0
            || field_loads[site].is_some()
        {
            return Err("Linux field load binding".into());
        }
        field_loads[site] = Some(field);
    }
    let mut arena_accesses = vec![false; words.len()];
    for &site in &options.linux_arena_accesses {
        if !matches!(
            shapes.get(site),
            Some(
                Shape::Load { .. }
                    | Shape::Store { .. }
                    | Shape::StoreImmediate { .. }
                    | Shape::Atomic { .. }
            )
        ) || kernel_loads[site]
            || context_loads[site]
            || field_loads[site].is_some()
            || options.linux_arena_start.is_none()
        {
            return Err("arena memory lowering site".into());
        }
        arena_accesses[site] = true;
    }
    if entries.iter().any(|&at| continuations[at]) {
        return Err("call to lddw continuation".into());
    }
    for (index, &entry) in entries.iter().enumerate() {
        let end = entries.get(index + 1).copied().unwrap_or(words.len());
        if !matches!(
            shapes[end - 1],
            Shape::Leave
                | Shape::IndirectTransfer
                | Shape::Transfer {
                    operation: OP_JA,
                    ..
                }
        ) {
            return Err(format!(
                "sub-program ends without EXIT or an unconditional jump at PC {}",
                end - 1
            ));
        }
        for pc in entry..end {
            if let Shape::Transfer { distance, .. } = shapes[pc] {
                let displacement = match distance {
                    TransferDistance::Offset => words[pc].offset as i64,
                    TransferDistance::Immediate => words[pc].immediate as i64,
                };
                let target = target(pc, displacement, words.len())?;
                if continuations[target] {
                    return Err(format!("jump to middle of lddw at PC {pc}"));
                }
                if target < entry || target >= end {
                    return Err(format!("jump out of bounds at PC {pc}"));
                }
            }
        }
    }
    for &(entry, _) in &options.frames {
        if !entries.contains(&entry) {
            return Err("frame size names an unknown function".into());
        }
    }
    // Every control-flow destination and observable operation starts a span.
    // A pure span spends its whole instruction cost before changing registers:
    // exhaustion returns zero, and its register-only prefix stays internal to
    // the invocation. Memory, helpers, calls, and returns retain their own
    // checks.
    let mut leaders = vec![false; words.len()];
    leaders[0] = true;
    for &entry in &entries {
        leaders[entry] = true;
    }
    if shapes.contains(&Shape::IndirectTransfer) {
        for (pc, leader) in leaders.iter_mut().enumerate() {
            *leader = !continuations[pc];
        }
    }
    for (pc, &shape) in shapes.iter().enumerate() {
        if continuations[pc] {
            continue;
        }
        if !register_only(shape) {
            leaders[pc] = true;
            if pc + 1 < words.len() {
                leaders[pc + 1] = true;
            }
        }
        if let Shape::Transfer { distance, .. } = shape {
            let displacement = match distance {
                TransferDistance::Offset => words[pc].offset as i64,
                TransferDistance::Immediate => words[pc].immediate as i64,
            };
            leaders[target(pc, displacement, words.len())?] = true;
        }
    }
    let mut costs = vec![0u32; words.len()];
    let mut start = 0;
    for pc in 0..words.len() {
        if leaders[pc] {
            start = pc;
        }
        if !continuations[pc] {
            costs[start] += 1;
        }
    }
    let mut b = FunctionBuilder::new(function, context);
    let entry = b.create_block();
    b.append_block_params_for_function_params(entry);
    let mut blocks = Vec::with_capacity(words.len());
    let mut span = entry;
    for &leader in &leaders {
        if leader {
            span = b.create_block();
        }
        blocks.push(span);
    }
    let failures: [Block; 5] = core::array::from_fn(|_| b.create_block());
    let finish = b.create_block();
    let returning = b.create_block();
    let helper_failed = b.create_block();
    let packet_end = b.create_block();
    let regs: [Variable; 11] =
        core::array::from_fn(|_| b.declare_var(types::I64));
    let depth = b.declare_var(types::I64);
    let fuel = b.declare_var(types::I64);
    let break_count = b.declare_var(types::I64);
    b.switch_to_block(entry);
    let env = b.block_params(entry)[0];
    let zero = b.ins().iconst(types::I64, 0);
    for r in regs {
        b.def_var(r, zero);
    }
    b.def_var(depth, zero);
    let initial_break_count = b.ins().iconst(types::I64, 8 * 1024 * 1024);
    b.def_var(break_count, initial_break_count);
    let initial_fuel = load(&mut b, env, offset_of!(Invocation, fuel));
    b.def_var(fuel, initial_fuel);
    let memory = load(&mut b, env, offset_of!(Invocation, memory));
    let context = if options.null_context {
        zero
    } else if let Some(address) = options.context_address {
        b.ins().iconst(types::I64, address as i64)
    } else {
        b.ins().iadd_imm(memory, options.context_offset as i64)
    };
    b.def_var(regs[1], context);
    let length = load(&mut b, env, offset_of!(Invocation, length));
    b.def_var(regs[2], length);
    let stack = load(&mut b, env, offset_of!(Invocation, stack));
    let stack_length = load(&mut b, env, offset_of!(Invocation, stack_length));
    let top = if let Some(top) = options.stack_top {
        let top = b.ins().iconst(types::I64, top as i64);
        let short = b.ins().icmp(IntCC::UnsignedGreaterThan, stack_length, top);
        guarded(&mut b, short, failures[2]);
        top
    } else {
        b.ins().iadd(stack, stack_length)
    };
    b.def_var(regs[10], top);
    if options.linux_callbacks {
        let callback = load(&mut b, env, offset_of!(Invocation, callback));
        let ordinary = b.ins().icmp_imm(IntCC::Equal, callback, 0);
        let invoke = b.create_block();
        b.ins().brif(ordinary, blocks[0], &[], invoke, &[]);
        b.switch_to_block(invoke);
        for (index, &register) in regs.iter().enumerate().take(6).skip(1) {
            let argument = load(
                &mut b,
                env,
                offset_of!(Invocation, arguments) + (index - 1) * 8,
            );
            b.def_var(register, argument);
        }
        let mut dispatch = Switch::new();
        let mut callbacks = BTreeSet::new();
        for (pc, word) in words.iter().enumerate() {
            if word.opcode == 0x18 && word.source() == 4 {
                callbacks.insert(target(
                    pc,
                    i64::from(word.immediate),
                    words.len(),
                )?);
            }
        }
        for at in callbacks {
            dispatch.set_entry((at + 1) as u128, blocks[at]);
        }
        dispatch.emit(&mut b, callback, failures[3]);
    } else {
        b.ins().jump(blocks[0], &[]);
    }
    let mut helper_signature = Signature::new(CallConv::SystemV);
    helper_signature.params.extend([
        AbiParam::new(types::I64),
        AbiParam::new(types::I32),
        AbiParam::new(types::I64),
        AbiParam::new(types::I64),
    ]);
    helper_signature.returns.push(AbiParam::new(types::I64));
    let helper_signature = b.import_signature(helper_signature);
    let mut return_switch = Switch::new();
    let mut constants = [None; 11];
    let mut dirty = [false; 11];
    for (pc, word) in words.iter().copied().enumerate() {
        if continuations[pc] {
            continue;
        }
        if leaders[pc] {
            constants.fill(None);
            dirty.fill(false);
            b.switch_to_block(blocks[pc]);
            let left_fuel = b.use_var(fuel);
            let short = b.ins().icmp_imm(
                IntCC::UnsignedLessThan,
                left_fuel,
                costs[pc] as i64,
            );
            guarded(&mut b, short, failures[0]);
            let left_fuel = b.ins().iadd_imm(left_fuel, -(costs[pc] as i64));
            b.def_var(fuel, left_fuel);
        }
        let dst = word.destination() as usize;
        let src = word.source() as usize;
        if frame_writes[pc] {
            let invalid = b.ins().iconst(types::I8, 1);
            guarded(&mut b, invalid, failures[4]);
        }
        let next = pc
            + if matches!(shapes[pc], Shape::Wide) {
                2
            } else {
                1
            };
        let branch = |displacement| -> Result<Block, String> {
            let at = target(pc, displacement, words.len())?;
            if continuations[at] {
                Err(format!("jump to middle of lddw at PC {pc}"))
            } else {
                Ok(blocks[at])
            }
        };
        if let Some(value) =
            folded(shapes[pc], word, words.get(pc + 1).copied(), &constants)?
        {
            constants[dst] = Some(value);
            dirty[dst] = true;
        } else {
            materialize_constants(
                &mut b, env, nonce, &regs, &constants, &mut dirty,
            );
            if register_only(shapes[pc]) {
                constants[dst] = None;
            }
            let left = b.use_var(regs[dst]);
            let source = b.use_var(regs[src]);
            if arena_accesses[pc] {
                let (width, signed) = match shapes[pc] {
                    Shape::Load { width, signed } => (width, signed),
                    Shape::Store { width }
                    | Shape::StoreImmediate { width }
                    | Shape::Atomic { width } => (width, false),
                    _ => unreachable!(),
                };
                let atomic = matches!(shapes[pc], Shape::Atomic { .. });
                let is_load = matches!(shapes[pc], Shape::Load { .. })
                    || atomic && word.immediate == 0x100;
                let address = if is_load { source } else { left };
                let stored =
                    if matches!(shapes[pc], Shape::StoreImmediate { .. }) {
                        immediate(&mut b, env, word.immediate as i64, nonce)
                    } else {
                        source
                    };
                let descriptor = u64::from(word.opcode)
                    | (u64::from(word.offset as u16) << 16)
                    | (u64::from(word.immediate as u32) << 32);
                let descriptor =
                    immediate(&mut b, env, descriptor as i64, nonce);
                let expected = b.use_var(regs[0]);
                let zero = b.ins().iconst(types::I64, 0);
                for (index, value) in
                    [address, descriptor, stored, expected, zero]
                        .into_iter()
                        .enumerate()
                {
                    b.ins().store(
                        MemFlags::trusted(),
                        value,
                        env,
                        (offset_of!(Invocation, arguments) + index * 8) as i32,
                    );
                }
                let function =
                    load(&mut b, env, offset_of!(Invocation, helper));
                let absent = b.ins().icmp_imm(IntCC::Equal, function, 0);
                guarded(&mut b, absent, failures[3]);
                let owner = load(&mut b, env, offset_of!(Invocation, owner));
                let ordinal =
                    b.ins().iconst(types::I32, i64::from(arena::ACCESS));
                let arguments = b
                    .ins()
                    .iadd_imm(env, offset_of!(Invocation, arguments) as i64);
                let status = b
                    .ins()
                    .iadd_imm(env, offset_of!(Invocation, status) as i64);
                let call = b.ins().call_indirect(
                    helper_signature,
                    function,
                    &[owner, ordinal, arguments, status],
                );
                let value = b.inst_results(call)[0];
                let status =
                    b.ins().load(types::I32, MemFlags::trusted(), status, 0);
                let failed = b.ins().icmp_imm(IntCC::NotEqual, status, 0);
                guarded(&mut b, failed, helper_failed);
                let destination = if is_load {
                    Some(dst)
                } else if atomic && word.immediate == 0xf1 {
                    Some(0)
                } else if atomic && word.immediate & 1 != 0 {
                    Some(src)
                } else {
                    None
                };
                if let Some(destination) = destination {
                    let value = narrowed(&mut b, value, integer(width)?);
                    let value = widened(&mut b, value, signed);
                    b.def_var(regs[destination], value);
                }
            } else if word.opcode == 0xbf && word.offset == 1 {
                let low = narrowed(&mut b, source, types::I32);
                let low = widened(&mut b, low, false);
                let value = if word.immediate == 65536 {
                    let high = immediate(
                        &mut b,
                        env,
                        (options.linux_arena_start.unwrap()
                            & !u64::from(u32::MAX))
                            as i64,
                        nonce,
                    );
                    let pointer = b.ins().bor(low, high);
                    let present = b.ins().icmp_imm(IntCC::NotEqual, low, 0);
                    b.ins().select(present, pointer, low)
                } else {
                    low
                };
                b.def_var(regs[dst], value);
            } else {
                match shapes[pc] {
                    Shape::IndirectTransfer => {
                        let function =
                            entries.partition_point(|&entry| entry <= pc) - 1;
                        let end = entries
                            .get(function + 1)
                            .copied()
                            .unwrap_or(words.len());
                        let mut destinations = Switch::new();
                        for at in entries[function]..end {
                            if !continuations[at] {
                                destinations.set_entry(at as u128, blocks[at]);
                            }
                        }
                        destinations.emit(&mut b, left, failures[1]);
                        continue;
                    }
                    Shape::Operate {
                        operation,
                        register,
                        wide,
                        signed,
                    } => {
                        let right = if register {
                            source
                        } else {
                            immediate(&mut b, env, word.immediate as i64, nonce)
                        };
                        let ty = if wide { types::I64 } else { types::I32 };
                        let a = narrowed(&mut b, left, ty);
                        let c = narrowed(&mut b, right, ty);
                        let result = match operation {
                            OP_ADD => b.ins().iadd(a, c),
                            OP_SUB => b.ins().isub(a, c),
                            OP_MUL => b.ins().imul(a, c),
                            OP_AND => b.ins().band(a, c),
                            OP_OR => b.ins().bor(a, c),
                            OP_XOR => b.ins().bxor(a, c),
                            OP_LSH => b.ins().ishl(a, c),
                            OP_RSH => b.ins().ushr(a, c),
                            OP_ARSH => b.ins().sshr(a, c),
                            OP_NEG => b.ins().ineg(a),
                            OP_MOV => c,
                            OP_DIV | OP_MOD => {
                                let is_zero =
                                    b.ins().icmp_imm(IntCC::Equal, c, 0);
                                let one = b.ins().iconst(ty, 1);
                                let mut divisor =
                                    b.ins().select(is_zero, one, c);
                                let overflow = if signed {
                                    let minus_one =
                                        b.ins().icmp_imm(IntCC::Equal, c, -1);
                                    let minimum = b.ins().icmp_imm(
                                        IntCC::Equal,
                                        a,
                                        if wide {
                                            i64::MIN
                                        } else {
                                            i32::MIN as i64
                                        },
                                    );
                                    let overflow =
                                        b.ins().band(minus_one, minimum);
                                    divisor =
                                        b.ins().select(overflow, one, divisor);
                                    Some(overflow)
                                } else {
                                    None
                                };
                                let mut answer = match (operation, signed) {
                                    (OP_DIV, true) => b.ins().sdiv(a, divisor),
                                    (OP_DIV, false) => b.ins().udiv(a, divisor),
                                    (_, true) => b.ins().srem(a, divisor),
                                    (_, false) => b.ins().urem(a, divisor),
                                };
                                let z = b.ins().iconst(ty, 0);
                                if let Some(overflow) = overflow {
                                    answer = b.ins().select(
                                        overflow,
                                        if operation == OP_DIV { a } else { z },
                                        answer,
                                    );
                                }
                                b.ins().select(
                                    is_zero,
                                    if operation == OP_DIV { z } else { a },
                                    answer,
                                )
                            }
                            _ => {
                                return Err(format!(
                                    "unsupported arithmetic at PC {pc}"
                                ));
                            }
                        };
                        let result = widened(&mut b, result, false);
                        b.def_var(regs[dst], result);
                    }
                    Shape::Extend { bits, wide } => {
                        let ty = integer(bits / 8)?;
                        let small = narrowed(&mut b, source, ty);
                        let extended = widened(&mut b, small, true);
                        let result = if wide {
                            extended
                        } else {
                            let low = narrowed(&mut b, extended, types::I32);
                            widened(&mut b, low, false)
                        };
                        b.def_var(regs[dst], result);
                    }
                    Shape::Swap { bits, order } => {
                        if !matches!(bits, 16 | 32 | 64) {
                            return Err(format!(
                                "invalid endian immediate at PC {pc}"
                            ));
                        }
                        let ty = integer(bits / 8)?;
                        let value = narrowed(&mut b, left, ty);
                        let value =
                            if matches!(order, Order::Big | Order::Reversed) {
                                b.ins().bswap(value)
                            } else {
                                value
                            };
                        let value = widened(&mut b, value, false);
                        b.def_var(regs[dst], value);
                    }
                    Shape::Wide => {
                        let value = if word.source() == 4 {
                            (target(pc, word.immediate as i64, words.len())?
                                + 1) as u64
                        } else {
                            word.immediate as u32 as u64
                                | ((words[pc + 1].immediate as u32 as u64)
                                    << 32)
                        };
                        let value = immediate(&mut b, env, value as i64, nonce);
                        b.def_var(regs[dst], value);
                    }
                    Shape::Load { width, signed } => {
                        let value = if let Some(field) = field_loads[pc] {
                            let address = aliased_memory_address(
                                &mut b,
                                env,
                                source,
                                field.offset,
                                field.width,
                                false,
                                options.stack_top,
                                options.kernel_address_ranges.as_deref(),
                                failures[4],
                            );
                            let loaded = b.ins().load(
                                integer(field.width)?,
                                MemFlags::new().with_notrap(),
                                address,
                                0,
                            );
                            let mut value = widened(&mut b, loaded, false);
                            if let Some(sentinel) = field.minus_one {
                                let same = b.ins().icmp_imm(
                                    IntCC::Equal,
                                    value,
                                    sentinel as i64,
                                );
                                let absent = b.ins().iconst(types::I64, -1);
                                value = b.ins().select(same, absent, value);
                            }
                            if field.shift != 0 {
                                value =
                                    b.ins().ushr_imm(value, field.shift as i64);
                            }
                            if signed || width < field.width || field.shift != 0
                            {
                                let narrowed =
                                    narrowed(&mut b, value, integer(width)?);
                                value = widened(&mut b, narrowed, signed);
                            }
                            value
                        } else if kernel_loads[pc] {
                            kernel_load(
                                &mut b,
                                env,
                                source,
                                word.offset,
                                (width, signed),
                                options.kernel_memory_ranges.as_deref(),
                                options.kernel_address_ranges.as_deref(),
                                failures[3],
                            )?
                        } else {
                            let address = aliased_memory_address(
                                &mut b,
                                env,
                                source,
                                word.offset,
                                width,
                                false,
                                options.stack_top,
                                if context_loads[pc] {
                                    None
                                } else {
                                    options.kernel_address_ranges.as_deref()
                                },
                                if context_loads[pc] {
                                    failures[3]
                                } else {
                                    failures[4]
                                },
                            );
                            if context_loads[pc] {
                                captured_address(
                                    &mut b,
                                    env,
                                    address,
                                    width,
                                    options
                                        .context_memory_ranges
                                        .as_deref()
                                        .unwrap(),
                                    failures[3],
                                );
                            }
                            let value = b.ins().load(
                                integer(width)?,
                                MemFlags::new().with_notrap(),
                                address,
                                0,
                            );
                            let mut value = widened(&mut b, value, signed);
                            if width == 4 && !signed {
                                for &(offset, pointer) in
                                    &options.linux_context_pointers
                                {
                                    let memory = load(
                                        &mut b,
                                        env,
                                        offset_of!(Invocation, memory),
                                    );
                                    let field = b.ins().iadd_imm(
                                        memory,
                                        (options.context_offset + offset)
                                            as i64,
                                    );
                                    let same = b.ins().icmp(
                                        IntCC::Equal,
                                        address,
                                        field,
                                    );
                                    let pointer = immediate(
                                        &mut b,
                                        env,
                                        pointer as i64,
                                        nonce,
                                    );
                                    value =
                                        b.ins().select(same, pointer, value);
                                }
                            }
                            value
                        };
                        b.def_var(regs[dst], value);
                    }
                    Shape::Store { width }
                    | Shape::StoreImmediate { width } => {
                        let address = aliased_memory_address(
                            &mut b,
                            env,
                            left,
                            word.offset,
                            width,
                            false,
                            options.stack_top,
                            options.kernel_address_ranges.as_deref(),
                            failures[4],
                        );
                        let value = if matches!(
                            shapes[pc],
                            Shape::StoreImmediate { .. }
                        ) {
                            immediate(&mut b, env, word.immediate as i64, nonce)
                        } else {
                            source
                        };
                        let value = narrowed(&mut b, value, integer(width)?);
                        b.ins().store(
                            MemFlags::new().with_notrap(),
                            value,
                            address,
                            0,
                        );
                    }
                    Shape::Atomic { width } => {
                        let action = run::atomic(word.immediate).map_err(|_| {
                        format!(
                            "Invalid immediate value {} for opcode {:02X}.",
                            word.immediate, word.opcode
                        )
                    })?;
                        let address = aliased_memory_address(
                            &mut b,
                            env,
                            if action == Atomic::LoadAcquire {
                                source
                            } else {
                                left
                            },
                            word.offset,
                            width,
                            true,
                            options.stack_top,
                            options.kernel_address_ranges.as_deref(),
                            failures[4],
                        );
                        let ty = integer(width)?;
                        let value = narrowed(&mut b, source, ty);
                        let (old, destination) = match action {
                            Atomic::LoadAcquire => (
                                b.ins().atomic_load(
                                    ty,
                                    MemFlags::trusted(),
                                    address,
                                ),
                                Some(dst),
                            ),
                            Atomic::StoreRelease => {
                                b.ins().atomic_store(
                                    MemFlags::trusted(),
                                    value,
                                    address,
                                );
                                (value, None)
                            }
                            Atomic::CompareAndSwap => {
                                let expected = b.use_var(regs[0]);
                                let expected = narrowed(&mut b, expected, ty);
                                (
                                    b.ins().atomic_cas(
                                        MemFlags::trusted(),
                                        address,
                                        expected,
                                        value,
                                    ),
                                    Some(0),
                                )
                            }
                            Atomic::Exchange => (
                                b.ins().atomic_rmw(
                                    ty,
                                    MemFlags::trusted(),
                                    AtomicRmwOp::Xchg,
                                    address,
                                    value,
                                ),
                                Some(src),
                            ),
                            Atomic::Operate { operation, fetch } => {
                                let op = match operation {
                                    OP_ADD => AtomicRmwOp::Add,
                                    OP_AND => AtomicRmwOp::And,
                                    OP_OR => AtomicRmwOp::Or,
                                    OP_XOR => AtomicRmwOp::Xor,
                                    _ => {
                                        return Err(
                                            "invalid atomic operation".into()
                                        );
                                    }
                                };
                                (
                                    b.ins().atomic_rmw(
                                        ty,
                                        MemFlags::trusted(),
                                        op,
                                        address,
                                        value,
                                    ),
                                    if fetch { Some(src) } else { None },
                                )
                            }
                        };
                        if let Some(dst) = destination {
                            let value = widened(&mut b, old, false);
                            b.def_var(regs[dst], value);
                        }
                    }
                    Shape::Transfer {
                        distance,
                        operation,
                        register,
                        wide,
                    } => {
                        let displacement = match distance {
                            TransferDistance::Offset => word.offset as i64,
                            TransferDistance::Immediate => {
                                word.immediate as i64
                            }
                        };
                        let destination = branch(displacement)?;
                        if operation == OP_JA {
                            b.ins().jump(destination, &[]);
                            continue;
                        }
                        if operation
                            == ::polytime_machine_ebpf::consts::OP_JCOND
                        {
                            let count = b.use_var(break_count);
                            let exhausted =
                                b.ins().icmp_imm(IntCC::Equal, count, 0);
                            let remaining = b.ins().iadd_imm(count, -1);
                            let remaining =
                                b.ins().select(exhausted, count, remaining);
                            b.def_var(break_count, remaining);
                            let next = *blocks
                                .get(next)
                                .ok_or("conditional break falls past image")?;
                            b.ins().brif(
                                exhausted,
                                destination,
                                &[],
                                next,
                                &[],
                            );
                            continue;
                        }
                        let ty = if wide { types::I64 } else { types::I32 };
                        let right = if register {
                            source
                        } else {
                            immediate(&mut b, env, word.immediate as i64, nonce)
                        };
                        let a = narrowed(&mut b, left, ty);
                        let c = narrowed(&mut b, right, ty);
                        let condition = if operation == OP_JSET {
                            let bits = b.ins().band(a, c);
                            b.ins().icmp_imm(IntCC::NotEqual, bits, 0)
                        } else {
                            let cc = match operation {
                                OP_JEQ => IntCC::Equal,
                                OP_JNE => IntCC::NotEqual,
                                OP_JGT => IntCC::UnsignedGreaterThan,
                                OP_JGE => IntCC::UnsignedGreaterThanOrEqual,
                                OP_JLT => IntCC::UnsignedLessThan,
                                OP_JLE => IntCC::UnsignedLessThanOrEqual,
                                OP_JSGT => IntCC::SignedGreaterThan,
                                OP_JSGE => IntCC::SignedGreaterThanOrEqual,
                                OP_JSLT => IntCC::SignedLessThan,
                                OP_JSLE => IntCC::SignedLessThanOrEqual,
                                _ => {
                                    return Err(
                                        "invalid branch comparison".into()
                                    );
                                }
                            };
                            b.ins().icmp(cc, a, c)
                        };
                        let next = *blocks
                            .get(next)
                            .ok_or("conditional branch falls past image")?;
                        b.ins().brif(condition, destination, &[], next, &[]);
                        continue;
                    }
                    Shape::Call => {
                        let n = b.use_var(depth);
                        let full = b.ins().icmp_imm(
                            IntCC::UnsignedGreaterThanOrEqual,
                            n,
                            options.call_depth as i64,
                        );
                        guarded(&mut b, full, failures[1]);
                        let function = entries
                            [entries.partition_point(|&entry| entry <= pc) - 1];
                        let bytes = options
                            .frames
                            .iter()
                            .find(|&&(at, _)| at == function)
                            .map_or(options.frame_bytes, |&(_, bytes)| bytes);
                        let fp = b.use_var(regs[10]);
                        let low = if let Some(top) = options.stack_top {
                            let top = b.ins().iconst(types::I64, top as i64);
                            b.ins().isub(top, stack_length)
                        } else {
                            load(&mut b, env, offset_of!(Invocation, stack))
                        };
                        let available = b.ins().isub(fp, low);
                        let short = b.ins().icmp_imm(
                            IntCC::UnsignedLessThan,
                            available,
                            bytes as i64,
                        );
                        guarded(&mut b, short, failures[2]);
                        let offset = b.ins().imul_imm(n, 80);
                        let frame = b.ins().iadd(env, offset);
                        let ret = b.ins().iconst(types::I64, next as i64);
                        b.ins().store(
                            MemFlags::trusted(),
                            ret,
                            frame,
                            offset_of!(Invocation, frames) as i32,
                        );
                        b.ins().store(
                            MemFlags::trusted(),
                            fp,
                            frame,
                            offset_of!(Invocation, frames) as i32 + 8,
                        );
                        for (r, &register) in
                            regs.iter().enumerate().take(10).skip(6)
                        {
                            let value = b.use_var(register);
                            b.ins().store(
                                MemFlags::trusted(),
                                value,
                                frame,
                                offset_of!(Invocation, frames) as i32
                                    + 16
                                    + ((r - 6) * 8) as i32,
                            );
                        }
                        let fp = b.ins().iadd_imm(fp, -(bytes as i64));
                        let count = b.use_var(break_count);
                        b.ins().store(
                            MemFlags::trusted(),
                            count,
                            frame,
                            offset_of!(Invocation, frames) as i32 + 48,
                        );
                        let count = b.ins().iconst(types::I64, 8 * 1024 * 1024);
                        b.def_var(break_count, count);
                        b.def_var(regs[10], fp);
                        let n = b.ins().iadd_imm(n, 1);
                        b.def_var(depth, n);
                        let resume = *blocks
                            .get(next)
                            .ok_or("call has no return instruction")?;
                        return_switch.set_entry(next as u128, resume);
                        b.ins().jump(branch(word.immediate as i64)?, &[]);
                        continue;
                    }
                    Shape::Leave => {
                        let n = b.use_var(depth);
                        let root = b.ins().icmp_imm(IntCC::Equal, n, 0);
                        b.ins().brif(root, finish, &[], returning, &[]);
                        continue;
                    }
                    shape @ (Shape::LinuxLoad8Abs
                    | Shape::LinuxLoad16BeAbs
                    | Shape::LinuxLoad32BeAbs
                    | Shape::LinuxLoad8Ind
                    | Shape::LinuxLoad16BeInd
                    | Shape::LinuxLoad32BeInd) => {
                        let width = match shape {
                            Shape::LinuxLoad8Abs | Shape::LinuxLoad8Ind => 1,
                            Shape::LinuxLoad16BeAbs
                            | Shape::LinuxLoad16BeInd => 2,
                            _ => 4,
                        };
                        let indirect = matches!(
                            shape,
                            Shape::LinuxLoad8Ind
                                | Shape::LinuxLoad16BeInd
                                | Shape::LinuxLoad32BeInd
                        );
                        let geometry =
                            load(&mut b, env, offset_of!(Invocation, packet));
                        let present = load(&mut b, geometry, 0);
                        let missing =
                            b.ins().icmp_imm(IntCC::Equal, present, 0);
                        guarded(&mut b, missing, failures[4]);
                        let memory =
                            load(&mut b, env, offset_of!(Invocation, memory));
                        let ctx = b.use_var(regs[6]);
                        let wrong = b.ins().icmp(IntCC::NotEqual, ctx, memory);
                        guarded(&mut b, wrong, failures[4]);
                        let k = immediate(
                            &mut b,
                            env,
                            word.immediate as i64,
                            nonce,
                        );
                        let k =
                            if indirect { b.ins().iadd(source, k) } else { k };
                        let k32 = b.ins().ireduce(types::I32, k);
                        let k = b.ins().sextend(types::I64, k32);
                        let below = b.ins().icmp_imm(
                            IntCC::SignedLessThan,
                            k,
                            -2_097_152,
                        );
                        guarded(&mut b, below, packet_end);
                        let start = load(&mut b, geometry, 8);
                        let data = load(&mut b, geometry, 16);
                        let network = load(&mut b, geometry, 24);
                        let link = load(&mut b, geometry, 32);
                        let end = load(&mut b, geometry, 40);
                        let from_link = b.ins().icmp_imm(
                            IntCC::SignedLessThan,
                            k,
                            -1_048_576,
                        );
                        let absent_link =
                            b.ins().icmp_imm(IntCC::Equal, link, -1);
                        let missing_link = b.ins().band(from_link, absent_link);
                        guarded(&mut b, missing_link, packet_end);
                        let link_offset = b.ins().iadd_imm(k, 2_097_152);
                        let link_index = b.ins().iadd(link, link_offset);
                        let network_offset = b.ins().iadd_imm(k, 1_048_576);
                        let network_index =
                            b.ins().iadd(network, network_offset);
                        let relative = b.ins().select(
                            from_link,
                            link_index,
                            network_index,
                        );
                        let ordinary = b.ins().iadd(data, k);
                        let negative =
                            b.ins().icmp_imm(IntCC::SignedLessThan, k, 0);
                        let index =
                            b.ins().select(negative, relative, ordinary);
                        let before =
                            b.ins().icmp(IntCC::UnsignedLessThan, index, start);
                        let last = b.ins().iadd_imm(index, width);
                        let after =
                            b.ins().icmp(IntCC::UnsignedGreaterThan, last, end);
                        let outside = b.ins().bor(before, after);
                        guarded(&mut b, outside, packet_end);
                        let address = b.ins().iadd(memory, index);
                        let ty = integer(width as u32)?;
                        let value =
                            b.ins().load(ty, MemFlags::trusted(), address, 0);
                        let value = if width == 1 {
                            value
                        } else {
                            b.ins().bswap(value)
                        };
                        let value = b.ins().uextend(types::I64, value);
                        b.def_var(regs[0], value);
                        let zero = b.ins().iconst(types::I64, 0);
                        for &register in &regs[1..6] {
                            b.def_var(register, zero);
                        }
                    }
                    Shape::HostCall { source } => {
                        if missing_helpers[pc] {
                            b.ins().jump(failures[3], &[]);
                            continue;
                        }
                        if options.linux_callbacks
                            && word.source() == 0
                            && matches!(source, HostCallSource::Immediate)
                            && word.immediate == 164
                        {
                            callback::emit_map(
                                &mut b,
                                callback::Site {
                                    env,
                                    regs: &regs,
                                    depth,
                                    image_words: words.len(),
                                    entries: &entries,
                                    blocks: &blocks,
                                    options,
                                    failures: &failures,
                                },
                                pc,
                                &mut return_switch,
                                helper_signature,
                                helper_failed,
                            )?;
                            continue;
                        }
                        if options.linux_callbacks
                            && word.source() == 0
                            && matches!(source, HostCallSource::Immediate)
                            && word.immediate == 181
                        {
                            callback::emit(
                                &mut b,
                                callback::Site {
                                    env,
                                    regs: &regs,
                                    depth,
                                    image_words: words.len(),
                                    entries: &entries,
                                    blocks: &blocks,
                                    options,
                                    failures: &failures,
                                },
                                pc,
                                &mut return_switch,
                            )?;
                            continue;
                        }
                        if options.linux_callbacks
                            && kernel_calls.get(&pc) == Some(&objects::TREE_ADD)
                        {
                            callback::emit_tree(
                                &mut b,
                                callback::Site {
                                    env,
                                    regs: &regs,
                                    depth,
                                    image_words: words.len(),
                                    entries: &entries,
                                    blocks: &blocks,
                                    options,
                                    failures: &failures,
                                },
                                pc,
                                &mut return_switch,
                                helper_signature,
                                helper_failed,
                                break_count,
                            )?;
                            continue;
                        }
                        let ordinal = match source {
                            HostCallSource::Immediate => {
                                let ordinal = kernel_calls
                                    .get(&pc)
                                    .map_or(word.immediate as i64, |&id| {
                                        i64::from(id)
                                    });
                                immediate(&mut b, env, ordinal, nonce)
                            }
                            HostCallSource::Register => left,
                        };
                        let too_large = b.ins().icmp_imm(
                            IntCC::UnsignedGreaterThan,
                            ordinal,
                            u32::MAX as i64,
                        );
                        guarded(&mut b, too_large, failures[3]);
                        let function =
                            load(&mut b, env, offset_of!(Invocation, helper));
                        let missing =
                            b.ins().icmp_imm(IntCC::Equal, function, 0);
                        guarded(&mut b, missing, failures[3]);
                        for (r, &register) in
                            regs.iter().enumerate().take(6).skip(1)
                        {
                            let value = b.use_var(register);
                            b.ins().store(
                                MemFlags::trusted(),
                                value,
                                env,
                                (offset_of!(Invocation, arguments)
                                    + (r - 1) * 8)
                                    as i32,
                            );
                        }
                        let owner =
                            load(&mut b, env, offset_of!(Invocation, owner));
                        let args = b.ins().iadd_imm(
                            env,
                            offset_of!(Invocation, arguments) as i64,
                        );
                        let status = b.ins().iadd_imm(
                            env,
                            offset_of!(Invocation, status) as i64,
                        );
                        let small = b.ins().ireduce(types::I32, ordinal);
                        let call = b.ins().call_indirect(
                            helper_signature,
                            function,
                            &[owner, small, args, status],
                        );
                        let answer = b.inst_results(call)[0];
                        b.def_var(regs[0], answer);
                        let status = b.ins().load(
                            types::I32,
                            MemFlags::trusted(),
                            env,
                            offset_of!(Invocation, status) as i32,
                        );
                        let failed =
                            b.ins().icmp_imm(IntCC::NotEqual, status, 0);
                        guarded(&mut b, failed, helper_failed);
                        if options.linux_tail_calls
                            && word.source() == 0
                            && matches!(source, HostCallSource::Immediate)
                            && word.immediate == 12
                        {
                            let count = load(
                                &mut b,
                                env,
                                offset_of!(Invocation, tail_calls),
                            );
                            let available = b.ins().icmp_imm(
                                IntCC::UnsignedLessThan,
                                count,
                                33,
                            );
                            let populated =
                                b.ins().icmp_imm(IntCC::NotEqual, answer, 0);
                            let selected = b.ins().band(available, populated);
                            let transfer = b.create_block();
                            let resume = b.create_block();
                            b.ins().brif(selected, transfer, &[], resume, &[]);
                            b.switch_to_block(transfer);
                            b.ins().store(
                                MemFlags::trusted(),
                                answer,
                                env,
                                offset_of!(Invocation, tail_target) as i32,
                            );
                            let remaining = b.use_var(fuel);
                            b.ins().store(
                                MemFlags::trusted(),
                                remaining,
                                env,
                                offset_of!(Invocation, fuel) as i32,
                            );
                            let zero = b.ins().iconst(types::I64, 0);
                            b.ins().return_(&[zero]);
                            b.switch_to_block(resume);
                            let zero = b.ins().iconst(types::I64, 0);
                            b.def_var(regs[0], zero);
                        }
                        if let Some(unwind) = options.unwind_helper {
                            let chosen = b.ins().icmp_imm(
                                IntCC::Equal,
                                ordinal,
                                unwind as i64,
                            );
                            let empty =
                                b.ins().icmp_imm(IntCC::Equal, answer, 0);
                            let unwind = b.ins().band(chosen, empty);
                            guarded(&mut b, unwind, finish);
                        }
                        if options.linux_timer_interrupts {
                            callback::emit_timer(
                                &mut b,
                                callback::Site {
                                    env,
                                    regs: &regs,
                                    depth,
                                    image_words: words.len(),
                                    entries: &entries,
                                    blocks: &blocks,
                                    options,
                                    failures: &failures,
                                },
                                pc,
                                &mut return_switch,
                                helper_signature,
                                helper_failed,
                                break_count,
                            )?;
                            continue;
                        }
                    }
                    _ => {
                        return Err(format!(
                            "native canonical BPF lowering lacks opcode {:#04x} at PC {pc}",
                            word.opcode
                        ));
                    }
                }
            }
        }
        if next >= words.len() || leaders[next] {
            materialize_constants(
                &mut b, env, nonce, &regs, &constants, &mut dirty,
            );
            let next =
                *blocks.get(next).ok_or("instruction falls past image")?;
            b.ins().jump(next, &[]);
        }
    }
    b.switch_to_block(returning);
    let n = b.use_var(depth);
    let n = b.ins().iadd_imm(n, -1);
    b.def_var(depth, n);
    let offset = b.ins().imul_imm(n, 80);
    let frame = b.ins().iadd(env, offset);
    let ret = load(&mut b, frame, offset_of!(Invocation, frames));
    let fp = load(&mut b, frame, offset_of!(Invocation, frames) + 8);
    b.def_var(regs[10], fp);
    let count = load(&mut b, frame, offset_of!(Invocation, frames) + 48);
    b.def_var(break_count, count);
    for (r, &register) in regs.iter().enumerate().take(10).skip(6) {
        let value = load(
            &mut b,
            frame,
            offset_of!(Invocation, frames) + 16 + (r - 6) * 8,
        );
        b.def_var(register, value);
    }
    return_switch.emit(&mut b, ret, failures[1]);
    b.switch_to_block(finish);
    let answer = b.use_var(regs[0]);
    b.ins().return_(&[answer]);
    for (i, block) in failures.into_iter().enumerate() {
        b.switch_to_block(block);
        let status = b.ins().iconst(types::I32, i as i64 + 1);
        b.ins().store(
            MemFlags::trusted(),
            status,
            env,
            offset_of!(Invocation, status) as i32,
        );
        let zero = b.ins().iconst(types::I64, 0);
        b.ins().return_(&[zero]);
    }
    b.switch_to_block(helper_failed);
    let zero = b.ins().iconst(types::I64, 0);
    b.ins().return_(&[zero]);
    b.switch_to_block(packet_end);
    let zero = b.ins().iconst(types::I64, 0);
    b.ins().return_(&[zero]);
    b.seal_all_blocks();
    b.finalize(config);
    Ok(())
}
