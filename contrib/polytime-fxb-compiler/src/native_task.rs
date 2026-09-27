//! Enter a compiled PolyASM callable through the serving EDF task ABI.

use polytime_machine_host::{file::Region, raw::Aarch64Image};

use crate::{
    device::{EdfTensorSlice, NativeDeviceTask},
    isa::{Condition, RngdAssembler, Width},
    native_codegen::NativeCallable,
};

/// One word of the portable function's invocation structure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvocationValue {
    Immediate(u64),
    /// Translate an EDF tensor address into the function's linear address space.
    TensorAddress(EdfTensorSlice),
    /// Read a scalar value from a loader-supplied tensor.
    TensorValue { source: EdfTensorSlice, width: Width },
}

/// Memory supplied by the EDF loader for one callable invocation.
///
/// The linear block holds `Aarch64Image::data` at its original guest offsets.
/// Its allocation also includes the guest stack and invocation words.
/// The native stack grows down through `native_stack.offset..block_bytes`.
/// `invalidate` contains tensor spans updated by the loader before entry.
/// `dirty` contains writable tensor spans, including mutable inputs.
#[derive(Clone, Debug)]
pub struct NativeTaskLayout {
    pub registers: EdfTensorSlice,
    pub linear_memory: EdfTensorSlice,
    pub native_stack: EdfTensorSlice,
    pub invocation_offset: u64,
    pub arguments: Vec<InvocationValue>,
    pub invalidate: Vec<EdfTensorSlice>,
    pub dirty: Vec<EdfTensorSlice>,
}

/// Wrap one source-selected callable in the EDF launch and return sequences.
pub fn emit_callable(callable: &NativeCallable, layout: &NativeTaskLayout)
    -> Result<NativeDeviceTask, String>
{
    emit_image(&callable.image, layout)
}

/// Combine a position-independent native image with its loader bindings.
pub fn emit_image(image: &Aarch64Image, layout: &NativeTaskLayout)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let entry = a.label();

    // The raw entry preserves X19 through X22 across the PolyASM call.
    a.mov_reg64(19, 0)?;
    a.mov_sp(20)?;
    a.mrs_fpcr(21)?;
    a.fpcr_ieee_nearest();

    if !layout.invalidate.is_empty() {
        a.dsb_sy();
        cache_line_geometry(&mut a)?;
        for tensor in &layout.invalidate {
            tensor_address(&mut a, 8, *tensor)?;
            a.edf_hbm_slot(10, 19, tensor.table_slot, 9)?;
            a.mov_imm64(11, tensor.block_bytes)?;
            a.add_reg64(10, 10, 11)?;
            a.and_reg64(8, 8, 13)?;
            let invalidate = a.label();
            let invalidated = a.label();
            a.bind(invalidate)?;
            a.cmp_reg64(8, 10)?;
            a.b_cond(Condition::Cs, invalidated)?;
            a.dc_ivac(8)?;
            a.add_reg64(8, 8, 12)?;
            a.b(invalidate)?;
            a.bind(invalidated)?;
        }
        a.dsb_sy();
    }

    tensor_address(&mut a, 0, layout.registers)?;
    tensor_address(&mut a, 1, layout.linear_memory)?;

    // A fresh register file supplies the portable call's entry state.
    a.mov_reg64(2, 0)?;
    a.mov_imm64(3, image.register_file_bytes as u64)?;
    a.add_reg64(3, 0, 3)?;
    let clear = a.label();
    let cleared = a.label();
    a.bind(clear)?;
    a.cmp_reg64(2, 3)?;
    a.b_cond(Condition::Cs, cleared)?;
    a.store(Width::Dword, 31, 2, 0)?;
    a.add_imm64(2, 2, 8)?;
    a.b(clear)?;
    a.bind(cleared)?;

    a.mov_imm64(2, layout.invocation_offset)?;
    a.add_reg64(2, 1, 2)?;
    for value in &layout.arguments {
        match *value {
            InvocationValue::Immediate(value) => a.mov_imm64(3, value)?,
            InvocationValue::TensorAddress(tensor) => {
                tensor_address(&mut a, 3, tensor)?;
                a.sub_reg64(3, 3, 1)?;
            }
            InvocationValue::TensorValue { source, width } => {
                tensor_address(&mut a, 3, source)?;
                a.load(width, 3, 3, 0)?;
            }
        }
        a.store(Width::Dword, 3, 2, 0)?;
        a.add_imm64(2, 2, 8)?;
    }
    a.mov_imm64(3, layout.invocation_offset)?;
    a.store(Width::Dword, 3, 0, Region::Integer.offset() as u32)?;

    // The EDF stack allocation supplies the AAPCS64 downward-growing stack.
    a.edf_hbm_slot(9, 19, layout.native_stack.table_slot, 10)?;
    a.mov_imm64(10, layout.native_stack.block_bytes)?;
    a.add_reg64(9, 9, 10)?;
    a.lsr_imm64(9, 9, 4)?;
    a.lsl_imm64(9, 9, 4)?;
    a.add_imm64(31, 9, 0)?;

    a.adr(16, entry)?;
    a.mov_imm64(17, image.entry_offset as u64)?;
    a.add_reg64(16, 16, 17)?;
    a.emit_word(0xd63f_0200); // blr x16
    a.mov_reg64(22, 0)?;

    cache_line_geometry(&mut a)?;

    for tensor in &layout.dirty {
        tensor_address(&mut a, 8, *tensor)?;
        a.edf_hbm_slot(10, 19, tensor.table_slot, 9)?;
        a.mov_imm64(11, tensor.block_bytes)?;
        a.add_reg64(10, 10, 11)?;
        a.and_reg64(8, 8, 13)?;
        let clean = a.label();
        let cleaned = a.label();
        a.bind(clean)?;
        a.cmp_reg64(8, 10)?;
        a.b_cond(Condition::Cs, cleaned)?;
        a.dc_cvac(8)?;
        a.add_reg64(8, 8, 12)?;
        a.b(clean)?;
        a.bind(cleaned)?;
    }
    a.dsb_sy();
    a.msr_fpcr(21)?;
    a.add_imm64(31, 20, 0)?;
    a.mov_reg64(0, 22)?;
    a.mov_imm64(9, 0xfb000)?;
    a.load(Width::Dword, 10, 9, 0x4fc0)?;
    a.br(10)?;

    while a.word_count() % 64 != 0 {
        a.emit_word(0xd503_201f); // nop
    }
    a.bind(entry)?;
    for bytes in image.text.chunks(4) {
        let mut word = [0_u8; 4];
        word[..bytes.len()].copy_from_slice(bytes);
        a.emit_word(u32::from_le_bytes(word));
    }
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

fn cache_line_geometry(a: &mut RngdAssembler) -> Result<(), String> {
    // CTR_EL0.DminLine gives the data-cache maintenance stride in words.
    a.emit_word(0xd53b_002c); // mrs x12, ctr_el0
    a.lsr_imm64(12, 12, 16)?;
    a.mov_imm64(13, 15)?;
    a.and_reg64(12, 12, 13)?;
    a.mov_imm64(13, 4)?;
    a.emit_word(0x9acc_21ac); // lslv x12, x13, x12
    a.sub_imm64(13, 12, 1)?;
    a.mov_imm64(14, u64::MAX)?;
    a.eor_reg64(13, 13, 14)
}

fn tensor_address(a: &mut RngdAssembler, register: u8, tensor: EdfTensorSlice)
    -> Result<(), String>
{
    a.edf_hbm_slot(register, 19, tensor.table_slot, 9)?;
    a.mov_imm64(9, tensor.offset)?;
    a.add_reg64(register, register, 9)
}
