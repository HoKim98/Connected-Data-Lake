//! Enter a compiled PolyASM callable through the serving stage task ABI.

use polytime_machine_host::{file::Region, raw::Aarch64Image};

use crate::compiler::{
    device::{NativeDeviceTask, TensorSlot},
    isa::{Condition, Label, RngdAssembler, Width},
    native_codegen::NativeCallable,
};
use crate::consts::compiler::native_task::{
    PROBE_COUNTERS, PROBE_IPC, SAVED_CONTEXT_BYTES, SCM_STACK_FLOOR,
};

/// One word of the portable function's invocation structure.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum InvocationValue {
    Immediate(u64),
    /// Translate an stage tensor address into the function's linear address
    /// space.
    TensorAddress(TensorSlot),
    /// Read a scalar value from a loader-supplied tensor.
    TensorValue {
        source: TensorSlot,
        width: Width,
    },
}

/// Memory supplied by the stage loader for one callable invocation.
///
/// The linear block holds `Aarch64Image::data` at its original guest offsets.
/// Its allocation also includes the guest stack and invocation words.
/// The native stack grows down through `native_stack.offset..block_bytes`.
/// `invalidate` contains tensor spans updated by the loader before entry.
/// `dirty` contains writable tensor spans, including mutable inputs.
#[derive(Clone, Debug)]
pub(crate) struct NativeTaskLayout {
    pub(crate) linear_memory: TensorSlot,
    pub(crate) native_stack: TensorSlot,
    pub(crate) invocation_offset: u64,
    pub(crate) arguments: Vec<InvocationValue>,
    /// SPM address of this stage's `{count, ticks}` pair; the lowering
    /// accumulates the callable's CNTVCT ticks there.
    pub(crate) profile: Option<u64>,
    /// With `profile`: time the memory and copy probes after the callable.
    pub(crate) probes: bool,
    /// Bodies read invocation words at `invocation_offset` in linear memory.
    pub(crate) linear_words: bool,
    /// Stage-profiled tasks record the device address of each of their first
    /// fourteen tensor arguments in the `{count}` word of the pairs here.
    pub(crate) port_records: Option<u64>,
    /// stage allocations whose device address the task stores at entry into
    /// the linear-memory byte offset paired with each.
    pub(crate) entry_addresses: Vec<(TensorSlot, u64)>,
    /// The argument structures the entry builds from the invocation words,
    /// and the argument registers of a register-protocol callee.
    pub(crate) arguments_entry: ArgumentsEntry,
}

/// How a callee enters from the invocation words. Word `w` is invocation
/// word `w`; every guest address is a linear-memory offset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ArgumentsEntry {
    /// Argument structures: the word and the linear-memory offset of the
    /// image the entry builds for it.
    pub(crate) structs: Vec<(usize, u64)>,
    /// Fields in breadth-first order: the word, its parent word, the byte
    /// offset in the parent and the field bytes (1, 2, 4 or 8).
    pub(crate) fields: Vec<(usize, usize, u64, u8)>,
    /// A register-protocol callee: each argument register and its word. A
    /// words-protocol callee takes the word array's address in register 0.
    pub(crate) registers: Option<Vec<(u8, usize)>>,
}

/// Wrap one source-selected callable in the stage launch and return sequences.
pub(crate) fn emit_callable(
    callable: &NativeCallable,
    layout: &NativeTaskLayout,
) -> Result<NativeDeviceTask, String> {
    emit_image(&callable.image, layout)
}

/// Combine a position-independent native image with its loader bindings.
pub(crate) fn emit_image(
    image: &Aarch64Image,
    layout: &NativeTaskLayout,
) -> Result<NativeDeviceTask, String> {
    let mut a = RngdAssembler::new();
    let copy_entry = a.label();
    let entry = a.label();

    // Retain the firmware's AAPCS64 context on its incoming stack.
    a.sub_imm64(31, 31, SAVED_CONTEXT_BYTES)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    // Profiled tasks time their own launch sequence from here.
    if layout.profile.is_some() {
        a.emit_word(0xd53b_e058); // mrs x24, cntvct_el0
    }
    // The raw entry preserves X19 through X22 across the PolyASM call.
    a.mov_reg64(19, 0)?;
    a.mov_sp(20)?;
    a.mrs_fpcr(21)?;
    a.fpcr_ieee_nearest();

    // stage tensors use the firmware's C0 Device mapping. Order loader DMA
    // completion before reading invocation data through that mapping.
    a.dsb_sy();

    // Keep mutable source registers below the firmware's incoming stack.
    a.mov_imm64(9, image.register_file_bytes.next_multiple_of(16) as u64)?;
    a.sub_reg64(0, 20, 9)?;
    a.add_imm64(31, 0, 0)?;
    tensor_address(&mut a, 1, layout.linear_memory)?;
    for &(tensor, offset) in &layout.entry_addresses {
        tensor_address(&mut a, 3, tensor)?;
        a.mov_imm64(2, offset)?;
        a.add_reg64(2, 1, 2)?;
        a.store(Width::Dword, 3, 2, 0)?;
    }

    // The task's SCM register file supplies the portable call's entry state:
    // +0 in 16-byte pairs over its 16-byte rounded reservation.
    a.mov_reg64(2, 0)?;
    a.mov_imm64(3, image.register_file_bytes.next_multiple_of(16) as u64)?;
    a.add_reg64(3, 0, 3)?;
    let clear = a.label();
    let cleared = a.label();
    a.bind(clear)?;
    a.cmp_reg64(2, 3)?;
    a.b_cond(Condition::Cs, cleared)?;
    a.emit_word(0xa881_7c1f | (2 << 5)); // stp xzr, xzr, [x2], #16
    a.b(clear)?;
    a.bind(cleared)?;

    // The invocation words go to an SCM copy below the register file, and to
    // linear memory when a body reads them there. The callable receives the
    // copy's guest address, linear base + offset with 64-bit wrap, so its
    // word reads take the Normal WB mapping at SCM latency.
    let words_bytes = (layout.arguments.len() as u64 * 8).next_multiple_of(64);
    a.mov_imm64(4, words_bytes)?;
    a.sub_reg64(4, 0, 4)?;
    a.add_imm64(31, 4, 0)?;
    a.mov_reg64(5, 4)?;
    a.mov_imm64(2, layout.invocation_offset)?;
    a.add_reg64(2, 1, 2)?;
    for (index, value) in layout.arguments.iter().enumerate() {
        match *value {
            InvocationValue::Immediate(value) => a.mov_imm64(3, value)?,
            InvocationValue::TensorAddress(tensor) => {
                tensor_address(&mut a, 3, tensor)?;
                if let Some(base) = layout.port_records.filter(|_| index < 14) {
                    a.mov_imm64(10, base + 16 * index as u64)?;
                    a.store(Width::Dword, 3, 10, 0)?;
                    a.store(Width::Dword, 31, 10, 8)?;
                    a.dc_civac(10)?;
                }
                a.sub_reg64(3, 3, 1)?;
            }
            InvocationValue::TensorValue { source, width } => {
                tensor_address(&mut a, 3, source)?;
                a.load(width, 3, 3, 0)?;
            }
        }
        if layout.linear_words {
            a.store(Width::Dword, 3, 2, 0)?;
            a.add_imm64(2, 2, 8)?;
        }
        a.store(Width::Dword, 3, 5, 0)?;
        a.add_imm64(5, 5, 8)?;
    }
    emit_arguments_entry(&mut a, &layout.arguments_entry, layout)?;

    // Statically sized call chains grow below the source-register frame
    // while they stay inside the firmware's Normal WB task window. Deeper
    // chains, recursion and dynamic calls use the stage's HBM stack allocation.
    let hbm_stack = a.label();
    let seated = a.label();
    if let Some(bytes) = image.native_stack_bytes {
        a.mov_imm64(10, bytes as u64)?;
        a.cmp_reg64(4, 10)?;
        a.b_cond(Condition::Cc, hbm_stack)?;
        a.sub_reg64(9, 4, 10)?;
        a.mov_imm64(10, SCM_STACK_FLOOR)?;
        a.cmp_reg64(9, 10)?;
        a.b_cond(Condition::Cc, hbm_stack)?;
        a.mov_reg64(9, 4)?;
        a.b(seated)?;
    }
    a.bind(hbm_stack)?;
    a.stage_hbm_slot(9, 19, layout.native_stack.table_slot, 10)?;
    a.mov_imm64(10, layout.native_stack.block_bytes)?;
    a.add_reg64(9, 9, 10)?;
    a.lsr_imm64(9, 9, 4)?;
    a.lsl_imm64(9, 9, 4)?;
    a.bind(seated)?;
    a.add_imm64(31, 9, 0)?;

    a.adr(16, entry)?;
    a.mov_imm64(17, image.entry_offset as u64)?;
    a.add_reg64(16, 16, 17)?;
    if let Some(address) = layout.profile {
        a.emit_word(0xd53b_e057); // mrs x23, cntvct_el0
        // The launch sequence's ticks accumulate in the stage's pair 30.
        a.emit_word(0xcb18_02e9); // sub x9, x23, x24
        a.mov_imm64(10, address + 16 * 30)?;
        emit_tick_accumulate(&mut a)?;
    }
    a.emit_word(0xd63f_0200); // blr x16
    a.mov_reg64(22, 0)?;
    if let Some(address) = layout.profile {
        a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
        a.emit_word(0xcb17_0129); // sub x9, x9, x23
        a.mov_imm64(10, address)?;
        emit_tick_accumulate(&mut a)?;
        if layout.probes {
            emit_memory_probe(&mut a, layout)?;
            emit_copy_probe(&mut a, layout, copy_entry)?;
        }
    }

    // Publish stores through the same Device mapping before task completion.
    a.dsb_sy();
    a.msr_fpcr(21)?;
    a.add_imm64(31, 20, 0)?;
    a.mov_reg64(0, 22)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, SAVED_CONTEXT_BYTES)?;
    a.mov_imm64(1, 0)?;
    a.mov_imm64(2, 0)?;
    a.branch_firmware(crate::target::YIELD)?;
    if layout.profile.is_some() && layout.probes {
        crate::compiler::native_core::append_copy(&mut a, copy_entry)?;
    }

    while !a.word_count().is_multiple_of(64) {
        a.emit_word(0xd503_201f); // nop
    }
    a.bind(entry)?;
    for bytes in image.text.chunks(4) {
        let mut word = [0_u8; 4];
        word[..bytes.len()].copy_from_slice(bytes);
        a.emit_word(u32::from_le_bytes(word));
    }
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// Task of a stage's second cluster: `body` runs with X20 = the linear
/// memory base (`linear_memory`'s X0 table slot) on the firmware's incoming
/// SCM stack, FPCR round-to-nearest, and its X0 status ends the task. The
/// body's static stack stays inside the Normal WB task window.
pub(crate) fn emit_worker(
    body: &NativeDeviceTask,
    linear_memory: TensorSlot,
    stack_bytes: usize,
) -> Result<NativeDeviceTask, String> {
    if stack_bytes as u64 + u64::from(SAVED_CONTEXT_BYTES) + 4096
        > 0x36_0000 - SCM_STACK_FLOOR
    {
        return Err(format!(
            "cluster worker stack {stack_bytes} bytes exceeds the SCM task window"
        ));
    }
    let mut a = RngdAssembler::new();
    let entry = a.label();
    a.sub_imm64(31, 31, SAVED_CONTEXT_BYTES)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.mov_reg64(19, 0)?;
    a.mrs_fpcr(21)?;
    a.fpcr_ieee_nearest();
    a.dsb_sy();
    tensor_address(&mut a, 20, linear_memory)?;
    a.bl(entry)?;
    a.mov_reg64(22, 0)?;
    a.dsb_sy();
    a.msr_fpcr(21)?;
    a.mov_reg64(0, 22)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, SAVED_CONTEXT_BYTES)?;
    a.mov_imm64(1, 0)?;
    a.mov_imm64(2, 0)?;
    a.branch_firmware(crate::target::YIELD)?;
    while !a.word_count().is_multiple_of(64) {
        a.emit_word(0xd503_201f);
    }
    a.bind(entry)?;
    for word in body.bytes.chunks(4) {
        a.emit_word(u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    Ok(NativeDeviceTask {
        bytes: a.finish()?,
        required_load_alignment: 256,
    })
}

/// The argument entry over the invocation words at X4 (their SCM copy) with
/// X1 the linear-memory base and X0 the register file: each structure word
/// takes its image's address, each field's word goes into its parent at its
/// offset, and the argument registers take their words, or register 0 the
/// word array's address. Uses X2, X3, X9 and X10.
fn emit_arguments_entry(
    a: &mut RngdAssembler,
    entry: &ArgumentsEntry,
    layout: &NativeTaskLayout,
) -> Result<(), String> {
    // X`value` into or out of invocation word `index`: the scaled
    // immediate reaches the first 4096 words from X4, a farther word takes
    // its address in X10 first.
    let word = |a: &mut RngdAssembler,
                store: bool,
                value: u8,
                index: usize|
     -> Result<(), String> {
        let offset = u32::try_from(index * 8)
            .map_err(|_| String::from("invocation word offset"))?;
        let (base, offset) = if offset / 8 > 4095 {
            a.mov_imm64(10, u64::from(offset))?;
            a.add_reg64(10, 4, 10)?;
            (10, 0)
        } else {
            (4, offset)
        };
        if store {
            a.store(Width::Dword, value, base, offset)
        } else {
            a.load(Width::Dword, value, base, offset)
        }
    };
    for &(index, image) in &entry.structs {
        a.mov_imm64(3, image)?;
        word(a, true, 3, index)?;
        if layout.linear_words {
            a.mov_imm64(2, layout.invocation_offset + index as u64 * 8)?;
            a.add_reg64(2, 1, 2)?;
            a.store(Width::Dword, 3, 2, 0)?;
        }
    }
    for &(index, parent, offset, bytes) in &entry.fields {
        let width = match bytes {
            1 => Width::Byte,
            2 => Width::Half,
            4 => Width::Word,
            8 => Width::Dword,
            other => return Err(format!("argument field of {other} bytes")),
        };
        word(a, false, 3, index)?;
        word(a, false, 9, parent)?;
        a.add_reg64(9, 9, 1)?;
        a.mov_imm64(10, offset)?;
        a.add_reg64(9, 9, 10)?;
        a.store(width, 3, 9, 0)?;
    }
    match &entry.registers {
        None => {
            a.sub_reg64(3, 4, 1)?;
            a.store(Width::Dword, 3, 0, Region::Integer.offset() as u32)?;
        }
        Some(registers) => {
            for &(register, index) in registers {
                word(a, false, 3, index)?;
                a.store(
                    Width::Dword,
                    3,
                    0,
                    Region::Integer.offset() as u32 + u32::from(register) * 8,
                )?;
            }
        }
    }
    Ok(())
}

fn tensor_address(
    a: &mut RngdAssembler,
    register: u8,
    tensor: TensorSlot,
) -> Result<(), String> {
    a.stage_hbm_slot(register, 19, tensor.table_slot, 9)?;
    a.mov_imm64(9, tensor.offset)?;
    a.add_reg64(register, register, 9)
}

/// Add one call and X9 ticks to the `{count, ticks}` pair at X10, then write
/// the line back for the host's IPC-window reader. Uses X11 and X12.
fn emit_tick_accumulate(a: &mut RngdAssembler) -> Result<(), String> {
    for word in tick_accumulate_words() {
        a.emit_word(word);
    }
    Ok(())
}

fn tick_accumulate_words() -> [u32; 5] {
    [
        0xa940_314b, // ldp x11, x12, [x10]
        0x9100_056b, // add x11, x11, #1
        0x8b09_018c, // add x12, x12, x9
        0xa900_314b, // stp x11, x12, [x10]
        0xd50b_7e2a,
    ] // dc civac, x10
}

/// Prefix the bulk-copy service with CNTVCT timing into the `{count, ticks}`
/// pair at `address`. The service convention holds: X9..X11 return as the
/// routine leaves them and every other register keeps its value.
pub(crate) fn profiled_service(
    text: &[u8],
    alignment: usize,
    address: u64,
) -> Vec<u8> {
    let mut words = vec![
        0xa9bc_7bfd_u32, // stp x29, x30, [sp, #-64]!
        0xa901_37ec,     // stp x12, x13, [sp, #16]
        0xa902_3fee,     // stp x14, x15, [sp, #32]
        0xd53b_e04c,     // mrs x12, cntvct_el0
        0xf900_1bec,     // str x12, [sp, #48]
    ];
    let call = words.len();
    words.extend([
        0,           // bl body
        0xf940_1bed, // ldr x13, [sp, #48]
        0xd53b_e04c, // mrs x12, cntvct_el0
        0xcb0d_018c, // sub x12, x12, x13
    ]);
    for shift in [0_u32, 16, 32, 48] {
        let part = ((address >> shift) & 0xffff) as u32;
        words.push(if shift == 0 {
            0xd280_000d | (part << 5)
        } else {
            0xf280_000d | ((shift / 16) << 21) | (part << 5)
        });
    }
    words.extend([
        0xa940_3dae, // ldp x14, x15, [x13]
        0x9100_05ce, // add x14, x14, #1
        0x8b0c_01ef, // add x15, x15, x12
        0xa900_3dae, // stp x14, x15, [x13]
        0xd50b_7e2d, // dc civac, x13
        0xa942_3fee, // ldp x14, x15, [sp, #32]
        0xa941_37ec, // ldp x12, x13, [sp, #16]
        0xa8c4_7bfd, // ldp x29, x30, [sp], #64
        0xd65f_03c0, // ret
    ]);
    let unit = alignment.max(4);
    let prefix = (words.len() * 4).next_multiple_of(unit);
    words[call] =
        0x9400_0000 | (((prefix - 4 * call) / 4) as u32 & 0x03ff_ffff);
    let mut bytes = words
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect::<Vec<_>>();
    while bytes.len() < prefix {
        bytes.extend(0xd503_201f_u32.to_le_bytes());
    }
    bytes.extend_from_slice(text);
    bytes
}

/// Prefix one replacement body with CNTVCT timing that accumulates into the
/// `{count, ticks}` pair at `address`. The body keeps its load alignment.
pub(crate) fn profiled_body(
    text: &[u8],
    alignment: usize,
    address: u64,
) -> Vec<u8> {
    let mut words = vec![
        0xa9be_7bfd_u32, // stp x29, x30, [sp, #-32]!
        0xd53b_e049,     // mrs x9, cntvct_el0
        0xf900_0be9,     // str x9, [sp, #16]
    ];
    let call = words.len();
    words.extend([
        0,           // bl body
        0xf940_0bea, // ldr x10, [sp, #16]
        0xd53b_e049, // mrs x9, cntvct_el0
        0xcb0a_0129, // sub x9, x9, x10
    ]);
    for shift in [0_u32, 16, 32, 48] {
        let part = ((address >> shift) & 0xffff) as u32;
        words.push(if shift == 0 {
            0xd280_000a | (part << 5)
        } else {
            0xf280_000a | ((shift / 16) << 21) | (part << 5)
        });
    }
    words.extend(tick_accumulate_words());
    words.push(0xa8c2_7bfd); // ldp x29, x30, [sp], #32
    words.push(0xd65f_03c0); // ret
    let unit = alignment.max(4);
    let prefix = (words.len() * 4).next_multiple_of(unit);
    words[call] =
        0x9400_0000 | (((prefix - 4 * call) / 4) as u32 & 0x03ff_ffff);
    let mut bytes = words
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect::<Vec<_>>();
    while bytes.len() < prefix {
        bytes.extend(0xd503_201f_u32.to_le_bytes());
    }
    bytes.extend_from_slice(text);
    bytes
}

/// Time the bulk-copy routine and data-cache maintenance: probe pairs 8..12
/// hold an 8 KiB and a 32 KiB HBM→SCM copy, an 8 KiB SCM→HBM copy, and
/// `DC CIVAC` / `DC IVAC` over 8 KiB of SCM.
fn emit_copy_probe(
    a: &mut RngdAssembler,
    layout: &NativeTaskLayout,
    copy_entry: Label,
) -> Result<(), String> {
    a.mov_sp(13)?;
    a.mov_imm64(10, 0x1_0000)?;
    a.sub_reg64(13, 13, 10)?;
    a.align_down_256(13, 13)?;
    tensor_address(a, 14, layout.linear_memory)?;
    a.add_imm64(14, 14, 255)?;
    a.align_down_256(14, 14)?;
    a.stage_hbm_slot(15, 19, layout.native_stack.table_slot, 9)?;
    a.add_imm64(15, 15, 255)?;
    a.align_down_256(15, 15)?;
    for (index, (destination, source, bytes)) in
        [(13_u8, 14_u8, 8192_u64), (13, 14, 32768), (15, 13, 8192)]
            .into_iter()
            .enumerate()
    {
        a.emit_word(0xd503_3f9f); // dsb sy
        a.emit_word(0xd503_3fdf); // isb
        a.emit_word(0xd53b_e050); // mrs x16, cntvct_el0
        a.mov_reg64(9, destination)?;
        a.mov_reg64(10, source)?;
        a.mov_imm64(11, bytes)?;
        crate::compiler::native_core::call_copy(a, copy_entry)?;
        a.emit_word(0xd503_3f9f);
        a.emit_word(0xd503_3fdf);
        a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
        a.sub_reg64(9, 9, 16)?;
        a.mov_imm64(10, PROBE_COUNTERS + 16 * (8 + index as u64))?;
        emit_tick_accumulate(a)?;
    }
    for (index, word) in [(11_u64, 0xd50b_7e20_u32), (12, 0xd508_7620)] {
        a.emit_word(0xd503_3f9f);
        a.emit_word(0xd503_3fdf);
        a.emit_word(0xd53b_e050); // mrs x16, cntvct_el0
        a.mov_reg64(17, 13)?;
        a.mov_imm64(24, 128)?;
        let next = a.label();
        a.bind(next)?;
        a.emit_word(word | 17); // dc civac / dc ivac, x17
        a.add_imm64(17, 17, 64)?;
        a.sub_imm64(24, 24, 1)?;
        a.cmp_imm64(24, 0)?;
        a.b_cond(Condition::Ne, next)?;
        a.emit_word(0xd503_3f9f);
        a.emit_word(0xd503_3fdf);
        a.emit_word(0xd53b_e049);
        a.sub_reg64(9, 9, 16)?;
        a.mov_imm64(10, PROBE_COUNTERS + 16 * index)?;
        emit_tick_accumulate(a)?;
    }
    Ok(())
}

/// Time 256 accesses of each kind: HBM x/q/q-pair loads, HBM x and q-pair
/// stores, SCM x loads, IPC-window x loads and stores. HBM loads read the
/// linear memory, HBM stores and SCM loads use the native stack areas.
fn emit_memory_probe(
    a: &mut RngdAssembler,
    layout: &NativeTaskLayout,
) -> Result<(), String> {
    // X13 source base for each probe; X14 counter.
    let probes: [(&str, u32, u32); 8] = [
        ("hbm", 0xf840_85a9, 8),        // ldr x9, [x13], #8
        ("hbm", 0x3cc1_05a0, 16),       // ldr q0, [x13], #16
        ("hbm", 0xacc1_05a0, 32),       // ldp q0, q1, [x13], #32
        ("hbm-stack", 0xf800_85a9, 8),  // str x9, [x13], #8
        ("hbm-stack", 0xac81_05a0, 32), // stp q0, q1, [x13], #32
        ("scm", 0xf840_85a9, 8),
        ("ipc", 0xf940_01a9, 0), // ldr x9, [x13]
        ("ipc", 0xf900_01a9, 0), // str x9, [x13]
    ];
    for (index, (region, word, _)) in probes.into_iter().enumerate() {
        match region {
            "hbm" => tensor_address(a, 13, layout.linear_memory)?,
            "hbm-stack" => {
                a.stage_hbm_slot(13, 19, layout.native_stack.table_slot, 9)?
            }
            "scm" => {
                a.mov_sp(13)?;
                a.sub_imm64(13, 13, 4080)?;
            }
            _ => a.mov_imm64(13, PROBE_IPC)?,
        }
        a.emit_word(0xd503_3f9f); // dsb sy
        a.emit_word(0xd503_3fdf); // isb
        a.emit_word(0xd53b_e04e); // mrs x14, cntvct_el0
        for _ in 0..256 {
            a.emit_word(word);
        }
        a.emit_word(0xd503_3f9f); // dsb sy
        a.emit_word(0xd503_3fdf); // isb
        a.emit_word(0xd53b_e049); // mrs x9, cntvct_el0
        a.sub_reg64(9, 9, 14)?;
        a.mov_imm64(10, PROBE_COUNTERS + 16 * index as u64)?;
        emit_tick_accumulate(a)?;
    }
    // Core identity: MIDR_EL1 and ID_AA64ISAR1_EL1 as one counter pair.
    a.emit_word(0xd538_0009); // mrs x9, midr_el1
    a.emit_word(0xd538_062b); // mrs x11, id_aa64isar1_el1
    a.mov_imm64(10, PROBE_COUNTERS + 16 * 16)?;
    a.emit_word(0xa900_2d49); // stp x9, x11, [x10]
    a.dc_civac(10)?;
    Ok(())
}
