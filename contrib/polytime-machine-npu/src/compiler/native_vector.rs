//! Callable FP32 operations executed by the RNGD vector arithmetic engine.

use crate::compiler::{device::NativeDeviceTask, device_vector,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width,
        TUC_YIELD_STACK_BYTES}};

pub use device_vector::UnaryOperation;

const FRAME_BYTES: usize = 96;
pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;
/// Two 32-byte DMA packets, beginning at a 32-byte-aligned guest address.
pub const WORKSPACE_BYTES: u64 = 64;
/// One input and one output packet for each physical vector slice.
pub const VECTOR_WORKSPACE_BYTES: u64 =
    2 * device_vector::PHYSICAL_SLICES * device_vector::PACKET_BYTES;
const VECTOR_BATCH_ELEMENTS: u64 =
    device_vector::PHYSICAL_SLICES * device_vector::FP32_LANES_PER_PACKET;
const VECTOR_OUTPUT_OFFSET: u64 = VECTOR_WORKSPACE_BYTES / 2;

/// FP32 byte offsets within the guest register file at X19.
#[derive(Clone, Copy, Debug)]
pub struct UnaryArguments {
    pub input_float: u32,
    pub output_float: u32,
}

/// Pointer and element-count slots in the guest integer register file.
#[derive(Clone, Copy, Debug)]
pub struct VectorArguments {
    pub input: u32,
    pub output: u32,
    pub length: u32,
}

/// Callee-saved registers, current array pointers, and packet counters.
const VECTOR_FRAME_BYTES: usize = 128;
pub const VECTOR_STACK_BYTES: usize = VECTOR_FRAME_BYTES + TUC_YIELD_STACK_BYTES;

/// Apply a vector unary operation to contiguous FP32 arrays. Each batch
/// distributes four source values per packet across the physical slices.
/// Tail packets carry the remaining source values followed by zero words.
pub fn emit_vector_callable(operation: UnaryOperation, arguments: VectorArguments,
    workspace: u64) -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let returned = a.label();
    let next_packet = a.label();
    let done = a.label();
    a.sub_imm64(31, 31, VECTOR_FRAME_BYTES as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local) in [(arguments.input, 96), (arguments.output, 104)] {
        a.mov_imm64(1, u64::from(slot) * 8)?;
        a.add_reg64(1, 19, 1)?;
        a.load(Width::Dword, 1, 1, 0)?;
        a.add_reg64(1, 20, 1)?;
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.mov_imm64(1, u64::from(arguments.length) * 8)?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Dword, 1, 1, 0)?;
    a.store(Width::Dword, 1, 31, 112)?;
    a.mov_imm64(21, workspace)?;
    a.add_reg64(21, 20, 21)?;
    a.add_imm64(22, 21, VECTOR_OUTPUT_OFFSET as u16)?;
    a.bind(next_packet)?;
    a.load(Width::Dword, 3, 31, 112)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(4, VECTOR_BATCH_ELEMENTS)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, 120)?;
    a.mov_reg64(2, 21)?;
    a.mov_imm64(4, VECTOR_WORKSPACE_BYTES / 8)?;
    let clear = a.label();
    a.bind(clear)?;
    a.store(Width::Dword, 31, 2, 0)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, clear)?;
    a.load(Width::Dword, 1, 31, 96)?;
    a.mov_reg64(2, 21)?;
    a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
    let pack = a.label();
    let next_input = a.label();
    a.bind(pack)?;
    a.load(Width::Word, 4, 1, 0)?;
    a.store(Width::Word, 4, 2, 0)?;
    a.add_imm64(1, 1, 4)?;
    a.add_imm64(2, 2, 4)?;
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, next_input)?;
    a.add_imm64(2, 2,
        (device_vector::PACKET_BYTES - device_vector::FP32_LANES_PER_PACKET * 4) as u16)?;
    a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
    a.bind(next_input)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, pack)?;
    a.store(Width::Dword, 1, 31, 96)?;
    // The packet workspace uses the firmware's C0 Device mapping.
    a.dsb_sy();
    append_packet(&mut a,
        device_vector::array_configuration(operation, 0, VECTOR_OUTPUT_OFFSET)?,
        returned)?;
    a.dsb_sy();
    a.mov_reg64(1, 22)?;
    a.load(Width::Dword, 2, 31, 104)?;
    a.load(Width::Dword, 3, 31, 120)?;
    a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
    let unpack = a.label();
    let next_output = a.label();
    a.bind(unpack)?;
    a.load(Width::Word, 4, 1, 0)?;
    a.store(Width::Word, 4, 2, 0)?;
    a.add_imm64(1, 1, 4)?;
    a.add_imm64(2, 2, 4)?;
    a.sub_imm64(6, 6, 1)?;
    a.cmp_imm64(6, 0)?;
    a.b_cond(Condition::Ne, next_output)?;
    a.add_imm64(1, 1,
        (device_vector::PACKET_BYTES - device_vector::FP32_LANES_PER_PACKET * 4) as u16)?;
    a.mov_imm64(6, device_vector::FP32_LANES_PER_PACKET)?;
    a.bind(next_output)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, unpack)?;
    a.store(Width::Dword, 2, 31, 104)?;
    a.load(Width::Dword, 3, 31, 112)?;
    a.load(Width::Dword, 4, 31, 120)?;
    a.sub_reg64(3, 3, 4)?;
    a.store(Width::Dword, 3, 31, 112)?;
    a.b(next_packet)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, VECTOR_FRAME_BYTES as u16)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// X19 supplies the guest register file; X20 supplies the guest memory base.
/// The vector engine computes the primitive and control instructions move bits.
pub fn emit_callable(operation: UnaryOperation, arguments: UnaryArguments,
    workspace: u64) -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let returned = a.label();
    a.sub_imm64(31, 31, FRAME_BYTES as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.mov_imm64(21, workspace)?;
    a.add_reg64(21, 20, 21)?;
    a.add_imm64(22, 21, 32)?;
    a.mov_imm64(1, u64::from(arguments.input_float))?;
    a.add_reg64(1, 19, 1)?;
    a.load(Width::Word, 2, 1, 0)?;
    a.store(Width::Word, 2, 21, 0)?;
    a.store(Width::Word, 31, 21, 4)?;
    for offset in (8..64).step_by(8) {
        a.store(Width::Dword, 31, 21, offset)?;
    }
    // The packet workspace uses the firmware's C0 Device mapping.
    a.dsb_sy();
    append_packet(&mut a, device_vector::configuration(operation, 0, 32)?, returned)?;
    a.dsb_sy();
    a.load(Width::Word, 2, 22, 0)?;
    a.mov_imm64(1, u64::from(arguments.output_float))?;
    a.add_reg64(1, 19, 1)?;
    a.store(Width::Word, 2, 1, 0)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, FRAME_BYTES as u16)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

/// X21/X22 hold the two HBM packet addresses throughout the queue program.
fn append_packet(a: &mut RngdAssembler,
    configuration: device_vector::NativeFp32UnaryConfiguration,
    returned: Label) -> Result<(), String>
{
    let entry = a.label();
    a.b(entry)?;
    let descriptors = configuration.dma.iter()
        .map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(configuration.main_sfr.bytes(), 16)?;
    a.bind(entry)?;
    for ((label, descriptor), (pointer, offset)) in descriptors.into_iter()
        .zip([25, 26, 27]).zip([(21, 16), (22, 16), (22, 24)]) {
        a.adr(descriptor, label)?;
        a.store(Width::Dword, pointer, descriptor, offset)?;
        clean_range(a, descriptor, 256)?;
    }
    a.adr(23, main)?;
    a.mov_imm64(24, 0xff_1000_a500_0000)?;
    a.orr_reg64(23, 23, 24)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let reg = TucOperand::Register;
    let empty = [imm(0); 4];
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait = TucCommand::wait(false, 1, 0);
    let dma_args = |register| [reg(register), imm(0xffff_ffff),
        imm(0xffff_ffff), imm(0xffff_ffff)];
    let commands = [
        (dma, dma_args(26)), (wait, empty),
        (dma, dma_args(25)), (wait, empty),
        (TucCommand::registers(4, [0; 4], false)?,
            [reg(23), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(false, 0, 0x2b), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(27)), (wait, empty),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15],
        Some(returned))
}

// DMA descriptors reside in the PE image's Normal WB allocation.
fn clean_range(a: &mut RngdAssembler, address: u8, bytes: u64) -> Result<(), String>
{
    a.emit_word(0xd53b_002a); // mrs x10, ctr_el0
    a.lsr_imm64(10, 10, 16)?;
    a.mov_imm64(11, 15)?;
    a.and_reg64(10, 10, 11)?;
    a.mov_imm64(11, 4)?;
    a.emit_word(0x9aca_216a); // lslv x10, x11, x10
    a.sub_imm64(11, 10, 1)?;
    a.mov_imm64(8, u64::MAX)?;
    a.eor_reg64(11, 11, 8)?;
    a.and_reg64(8, address, 11)?;
    a.mov_imm64(9, bytes)?;
    a.add_reg64(9, address, 9)?;
    let next = a.label();
    let done = a.label();
    a.dsb_sy();
    a.bind(next)?;
    a.cmp_reg64(8, 9)?;
    a.b_cond(Condition::Cs, done)?;
    a.dc_cvac(8)?;
    a.add_reg64(8, 8, 10)?;
    a.b(next)?;
    a.bind(done)?;
    a.dsb_sy();
    Ok(())
}
