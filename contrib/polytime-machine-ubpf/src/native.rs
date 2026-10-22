//! Native lowering of canonical BPF words inside the Polytime machine.
//!
//! The lowering groups straight-line arithmetic into IR spans. Calls and
//! returns use a bounded BPF frame array, while ordinary arithmetic, memory
//! operations, and branches execute as CPU instructions. Helper dispatch stays
//! indirect so an owner can replace its helper table between invocations.
//!
//! This path executes the trusted Legacy profile. The Safe profile retains
//! its provenance-aware interpreter. Calling native code requires the owner
//! to establish the validity of every guest address and helper operation.

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub mod network;

use crate::{
    ExecutionProfile,
    run::{self, Atomic, HostCallSource, Order, Shape, TransferDistance},
};
use core::{ffi::c_void, mem::offset_of, ptr::NonNull};
use cranelift_codegen::{
    Context,
    control::ControlPlane,
    ir::{
        AbiParam, AtomicRmwOp, Block, Function, InstBuilder, MemFlags,
        Signature, Type, Value, condcodes::IntCC, types,
    },
    isa::{self, CallConv},
    settings::{self, Configurable},
};
use cranelift_frontend::{
    FunctionBuilder, FunctionBuilderContext, Switch, Variable,
};
use polytime_machine_ebpf::{Insn, consts::*};
use std::{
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

/// Maximum canonical instruction words in a native image.
pub const MAX_INSTRUCTIONS: usize = 1_000_000;

/// Compilation choices shared by a native image and its invocation entry.
#[derive(Clone, Debug)]
pub struct NativeOptions {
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
}
impl Default for NativeOptions {
    fn default() -> Self {
        Self {
            frame_bytes: 256,
            frames: Vec::new(),
            call_depth: 8,
            blind_constants: false,
            register_order: 0,
            unwind_helper: None,
            helpers: None,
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
    status: u32,
    arguments: [u64; 5],
    frames: [[u64; 6]; 32],
}

/// A native return and its execution status. Status 0 denotes normal return,
/// 1 exhausted fuel, 2 exhausted call frames, 3 exhausted BPF stack,
/// 4 a missing helper, 5 an invalid memory access, and other values a
/// helper-selected failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeOutcome {
    pub value: u64,
    pub status: u32,
}

/// Immutable CPU code together with its immediate blinding key.
pub struct NativeImage {
    code: Vec<u8>,
    nonce: u64,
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
            || options.frame_bytes % 16 != 0
            || options.frames.iter().any(|(_, bytes)| bytes % 16 != 0)
        {
            return Err(
                "native image dimensions or frame alignment are invalid".into(),
            );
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
        lower(words, options, nonce, &mut function, &mut context)?;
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
        })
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
            status: 0,
            arguments: [0; 5],
            frames: [[0; 6]; 32],
        };
        let entry: unsafe extern "C" fn(*mut Invocation) -> u64 =
            unsafe { core::mem::transmute(entry) };
        let value = unsafe { entry(&mut invocation) };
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
        Shape::Wide => Ok(Some(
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

fn memory_address(
    b: &mut FunctionBuilder<'_>,
    env: Value,
    base: Value,
    offset: i16,
    width: u32,
    aligned: bool,
    failure: Block,
) -> Value {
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
    let outside = b.ins().icmp_imm(IntCC::Equal, inside, 0);
    guarded(b, outside, failure);
    address
}

fn lower(
    words: &[Insn],
    options: &NativeOptions,
    nonce: u64,
    function: &mut Function,
    context: &mut FunctionBuilderContext,
) -> Result<(), String> {
    let mut shapes = Vec::with_capacity(words.len());
    let mut continuations = vec![false; words.len()];
    let mut entries = vec![0];
    let mut pc = 0;
    while pc < words.len() {
        let word = words[pc];
        if word.destination() > 10 {
            return Err(format!("invalid destination register at PC {pc}"));
        }
        if word.source() > 10 {
            return Err(format!("invalid source register at PC {pc}"));
        }
        if word.opcode == 0x18 && word.source() != 0 {
            return Err(format!("invalid source register for LDDW at PC {pc}"));
        }
        let shape = run::shape(word).map_err(|_| {
            format!("unknown opcode {:#04x} at PC {pc}", word.opcode)
        })?;
        if let Shape::Swap { bits, .. } = shape {
            if !matches!(bits, 16 | 32 | 64) {
                return Err(format!("invalid endian immediate at PC {pc}"));
            }
        }
        if let Shape::HostCall {
            source: HostCallSource::Immediate,
        } = shape
        {
            if let Some(helpers) = &options.helpers {
                if !helpers.contains(&(word.immediate as u32)) {
                    return Err(format!(
                        "call to nonexistent function {} at PC {pc}",
                        word.immediate as u32
                    ));
                }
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
        if matches!(shape, Shape::Call) {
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
            return Err(format!("write to frame pointer at PC {pc}"));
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
    if entries.iter().any(|&at| continuations[at]) {
        return Err("call to lddw continuation".into());
    }
    for (index, &entry) in entries.iter().enumerate() {
        let end = entries.get(index + 1).copied().unwrap_or(words.len());
        if !matches!(
            shapes[end - 1],
            Shape::Leave
                | Shape::Transfer {
                    operation: OP_JA,
                    ..
                }
        ) {
            return Err(format!(
                "sub-program does not end with EXIT or unconditional jump at PC {}",
                end - 1
            ));
        }
        for pc in entry..end {
            if let Shape::Transfer {
                distance,
                operation,
                ..
            } = shapes[pc]
            {
                let displacement = match distance {
                    TransferDistance::Offset => words[pc].offset as i64,
                    TransferDistance::Immediate => words[pc].immediate as i64,
                };
                let target = target(pc, displacement, words.len())?;
                if continuations[target] {
                    return Err(format!("jump to middle of lddw at PC {pc}"));
                }
                if operation == OP_JA && target == pc {
                    return Err(format!("infinite loop at PC {pc}"));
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
    // the invocation. Memory, helpers, calls, and returns retain their own checks.
    let mut leaders = vec![false; words.len()];
    leaders[0] = true;
    for &entry in &entries {
        leaders[entry] = true;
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
    let regs: [Variable; 11] =
        core::array::from_fn(|_| b.declare_var(types::I64));
    let depth = b.declare_var(types::I64);
    let fuel = b.declare_var(types::I64);
    b.switch_to_block(entry);
    let env = b.block_params(entry)[0];
    let zero = b.ins().iconst(types::I64, 0);
    for r in regs {
        b.def_var(r, zero);
    }
    b.def_var(depth, zero);
    let initial_fuel = load(&mut b, env, offset_of!(Invocation, fuel));
    b.def_var(fuel, initial_fuel);
    let memory = load(&mut b, env, offset_of!(Invocation, memory));
    b.def_var(regs[1], memory);
    let length = load(&mut b, env, offset_of!(Invocation, length));
    b.def_var(regs[2], length);
    let stack = load(&mut b, env, offset_of!(Invocation, stack));
    let stack_length = load(&mut b, env, offset_of!(Invocation, stack_length));
    let top = b.ins().iadd(stack, stack_length);
    b.def_var(regs[10], top);
    b.ins().jump(blocks[0], &[]);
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
            match shapes[pc] {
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
                            let is_zero = b.ins().icmp_imm(IntCC::Equal, c, 0);
                            let one = b.ins().iconst(ty, 1);
                            let mut divisor = b.ins().select(is_zero, one, c);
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
                                let overflow = b.ins().band(minus_one, minimum);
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
                    let value = if matches!(order, Order::Big | Order::Reversed)
                    {
                        b.ins().bswap(value)
                    } else {
                        value
                    };
                    let value = widened(&mut b, value, false);
                    b.def_var(regs[dst], value);
                }
                Shape::Wide => {
                    let value = word.immediate as u32 as u64
                        | ((words[pc + 1].immediate as u32 as u64) << 32);
                    let value = immediate(&mut b, env, value as i64, nonce);
                    b.def_var(regs[dst], value);
                }
                Shape::Load { width, signed } => {
                    let address = memory_address(
                        &mut b,
                        env,
                        source,
                        word.offset,
                        width,
                        false,
                        failures[4],
                    );
                    let value = b.ins().load(
                        integer(width)?,
                        MemFlags::new().with_notrap(),
                        address,
                        0,
                    );
                    let value = widened(&mut b, value, signed);
                    b.def_var(regs[dst], value);
                }
                Shape::Store { width } | Shape::StoreImmediate { width } => {
                    let address = memory_address(
                        &mut b,
                        env,
                        left,
                        word.offset,
                        width,
                        false,
                        failures[4],
                    );
                    let value =
                        if matches!(shapes[pc], Shape::StoreImmediate { .. }) {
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
                    let address = memory_address(
                        &mut b,
                        env,
                        left,
                        word.offset,
                        width,
                        true,
                        failures[4],
                    );
                    let ty = integer(width)?;
                    let value = narrowed(&mut b, source, ty);
                    let action = run::atomic(word.immediate).map_err(|_| {
                        format!(
                            "Invalid immediate value {} for opcode {:02X}.",
                            word.immediate, word.opcode
                        )
                    })?;
                    let (old, destination) = match action {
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
                        TransferDistance::Immediate => word.immediate as i64,
                    };
                    let destination = branch(displacement)?;
                    if operation == OP_JA {
                        b.ins().jump(destination, &[]);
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
                            _ => return Err("invalid branch comparison".into()),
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
                    let low = load(&mut b, env, offset_of!(Invocation, stack));
                    let available = b.ins().isub(fp, low);
                    let short = b.ins().icmp_imm(
                        IntCC::UnsignedLessThan,
                        available,
                        bytes as i64,
                    );
                    guarded(&mut b, short, failures[2]);
                    let offset = b.ins().imul_imm(n, 48);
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
                    for r in 6..10 {
                        let value = b.use_var(regs[r]);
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
                Shape::HostCall { source } => {
                    let ordinal = match source {
                        HostCallSource::Immediate => {
                            immediate(&mut b, env, word.immediate as i64, nonce)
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
                    let missing = b.ins().icmp_imm(IntCC::Equal, function, 0);
                    guarded(&mut b, missing, failures[3]);
                    for r in 1..6 {
                        let value = b.use_var(regs[r]);
                        b.ins().store(
                            MemFlags::trusted(),
                            value,
                            env,
                            (offset_of!(Invocation, arguments) + (r - 1) * 8)
                                as i32,
                        );
                    }
                    let owner =
                        load(&mut b, env, offset_of!(Invocation, owner));
                    let args = b.ins().iadd_imm(
                        env,
                        offset_of!(Invocation, arguments) as i64,
                    );
                    let status = b
                        .ins()
                        .iadd_imm(env, offset_of!(Invocation, status) as i64);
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
                    let failed = b.ins().icmp_imm(IntCC::NotEqual, status, 0);
                    guarded(&mut b, failed, helper_failed);
                    if let Some(unwind) = options.unwind_helper {
                        let chosen = b.ins().icmp_imm(
                            IntCC::Equal,
                            ordinal,
                            unwind as i64,
                        );
                        let empty = b.ins().icmp_imm(IntCC::Equal, answer, 0);
                        let unwind = b.ins().band(chosen, empty);
                        guarded(&mut b, unwind, finish);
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
    let offset = b.ins().imul_imm(n, 48);
    let frame = b.ins().iadd(env, offset);
    let ret = load(&mut b, frame, offset_of!(Invocation, frames));
    let fp = load(&mut b, frame, offset_of!(Invocation, frames) + 8);
    b.def_var(regs[10], fp);
    for r in 6..10 {
        let value = load(
            &mut b,
            frame,
            offset_of!(Invocation, frames) + 16 + (r - 6) * 8,
        );
        b.def_var(regs[r], value);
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
    b.seal_all_blocks();
    b.finalize();
    Ok(())
}
