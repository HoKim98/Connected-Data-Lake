//! First-index BF16 argmax through the RNGD vector integer reduction path.

use crate::compiler::{device::NativeDeviceTask, device_argmax,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width,
        TUC_YIELD_STACK_BYTES}};

const FRAME_BYTES: usize = 144;
pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;
pub const WORKSPACE_BYTES: u64 = device_argmax::INPUT_BYTES + device_argmax::OUTPUT_BYTES;
const FRESH_ELEMENTS: u64 = device_argmax::CANDIDATES - 1;

/// Input pointer, element count, and returned index use guest integer slots.
#[derive(Clone, Copy, Debug)]
pub struct ArgmaxArguments {
    pub input: u32,
    pub length: u32,
    pub output: u32,
}

/// The first packet element carries the preceding winner, so equal values
/// select the earliest source index across every batch. Integer memory moves
/// preserve original BF16 bits; Branch, Logic, and IntMax perform selection.
pub fn emit_callable(arguments: ArgmaxArguments, workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let returned = a.label();
    let next_batch = a.label();
    let done = a.label();
    a.sub_imm64(31, 31, FRAME_BYTES as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.load(Width::Dword, 1, 19, arguments.input * 8)?;
    a.add_reg64(1, 20, 1)?;
    a.store(Width::Dword, 1, 31, 96)?;
    a.load(Width::Dword, 1, 19, arguments.length * 8)?;
    a.store(Width::Dword, 31, 31, 120)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.sub_imm64(1, 1, 1)?;
    a.store(Width::Dword, 1, 31, 104)?;
    a.load(Width::Dword, 1, 31, 96)?;
    a.load(Width::Half, 2, 1, 0)?;
    a.store(Width::Half, 2, 31, 112)?;
    a.add_imm64(1, 1, 2)?;
    a.store(Width::Dword, 1, 31, 96)?;
    a.mov_imm64(1, 1)?;
    a.store(Width::Dword, 1, 31, 128)?;
    a.mov_imm64(21, workspace)?;
    a.add_reg64(21, 20, 21)?;
    a.add_imm64(22, 21, device_argmax::INPUT_BYTES as u16)?;
    a.bind(next_batch)?;
    a.load(Width::Dword, 3, 31, 104)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.mov_imm64(4, FRESH_ELEMENTS)?;
    a.cmp_reg64(3, 4)?;
    a.csel64(3, 3, 4, Condition::Cc)?;
    a.store(Width::Dword, 3, 31, 136)?;
    a.mov_reg64(2, 21)?;
    a.mov_imm64(4, device_argmax::INPUT_BYTES / 8)?;
    a.mov_imm64(5, 0xffff_0000_ffff_0000)?;
    let fill = a.label();
    a.bind(fill)?;
    a.store(Width::Dword, 5, 2, 0)?;
    a.add_imm64(2, 2, 8)?;
    a.sub_imm64(4, 4, 1)?;
    a.cmp_imm64(4, 0)?;
    a.b_cond(Condition::Ne, fill)?;
    for offset in (0..device_argmax::OUTPUT_BYTES as u32).step_by(8) {
        a.store(Width::Dword, 31, 22, offset)?;
    }
    // Position tags are packet layout constants. The hardware preserves the
    // selected tag through its integer reduction. The batch range determines
    // each fresh element's global index, while position zero retains its winner.
    a.mov_imm64(4, 0xffff)?;
    a.store(Width::Half, 4, 21, 0)?;
    a.load(Width::Half, 4, 31, 112)?;
    a.store(Width::Half, 4, 21, 2)?;
    a.load(Width::Dword, 1, 31, 96)?;
    a.add_imm64(2, 21, 4)?;
    a.mov_imm64(7, 0xfffe)?;
    a.load(Width::Dword, 5, 31, 128)?;
    let pack = a.label();
    a.bind(pack)?;
    a.load(Width::Half, 4, 1, 0)?;
    a.store(Width::Half, 7, 2, 0)?;
    a.store(Width::Half, 4, 2, 2)?;
    a.add_imm64(1, 1, 2)?;
    a.add_imm64(2, 2, 4)?;
    a.sub_imm64(7, 7, 1)?;
    a.add_imm64(5, 5, 1)?;
    a.sub_imm64(3, 3, 1)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Ne, pack)?;
    a.store(Width::Dword, 1, 31, 96)?;
    a.store(Width::Dword, 5, 31, 128)?;
    a.dsb_sy();
    append_batch(&mut a, returned)?;
    a.dsb_sy();
    a.load(Width::Half, 3, 22, 0)?;
    a.mov_imm64(4, 0xffff)?;
    a.sub_reg64(3, 4, 3)?;
    let retained = a.label();
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, retained)?;
    a.load(Width::Dword, 4, 31, 128)?;
    a.load(Width::Dword, 5, 31, 136)?;
    a.sub_reg64(4, 4, 5)?;
    a.add_reg64(4, 4, 3)?;
    a.sub_imm64(4, 4, 1)?;
    a.store(Width::Dword, 4, 31, 120)?;
    a.bind(retained)?;
    a.lsl_imm64(3, 3, 2)?;
    a.add_reg64(3, 21, 3)?;
    a.load(Width::Half, 4, 3, 2)?;
    a.store(Width::Half, 4, 31, 112)?;
    a.load(Width::Dword, 3, 31, 104)?;
    a.load(Width::Dword, 4, 31, 136)?;
    a.sub_reg64(3, 3, 4)?;
    a.store(Width::Dword, 3, 31, 104)?;
    a.b(next_batch)?;
    a.bind(done)?;
    a.load(Width::Dword, 2, 31, 120)?;
    a.store(Width::Dword, 2, 19, arguments.output * 8)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, FRAME_BYTES as u16)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

fn append_batch(a: &mut RngdAssembler, returned: Label) -> Result<(), String> {
    let configuration = device_argmax::configuration(0, device_argmax::INPUT_BYTES)?;
    let entry = a.label();
    a.b(entry)?;
    let descriptors = configuration.dma.iter()
        .map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(configuration.main_sfr[0].bytes(), 16)?;
    let reduce = a.append_data_aligned(configuration.main_sfr[1].bytes(), 16)?;
    a.bind(entry)?;
    for ((label, descriptor), (pointer, offset)) in descriptors.into_iter()
        .zip([25, 26, 27]).zip([(21, 16), (22, 16), (22, 24)]) {
        a.adr(descriptor, label)?;
        a.store(Width::Dword, pointer, descriptor, offset)?;
        publish_descriptor(a, descriptor)?;
    }
    a.adr(24, main)?;
    a.adr(28, reduce)?;
    a.mov_imm64(29, 0xff_1000_a500_0000)?;
    a.orr_reg64(24, 24, 29)?;
    a.orr_reg64(28, 28, 29)?;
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
            [reg(24), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(false, 0, 0x2b), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (TucCommand::registers(4, [0; 4], false)?,
            [reg(28), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(false, 0, 0x2b), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(27)), (wait, empty),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15], Some(returned))
}

fn publish_descriptor(a: &mut RngdAssembler, address: u8) -> Result<(), String> {
    a.emit_word(0xd53b_002a);
    a.lsr_imm64(10, 10, 16)?;
    a.mov_imm64(11, 15)?;
    a.and_reg64(10, 10, 11)?;
    a.mov_imm64(11, 4)?;
    a.emit_word(0x9aca_216a);
    a.sub_imm64(11, 10, 1)?;
    a.mov_imm64(8, u64::MAX)?;
    a.eor_reg64(11, 11, 8)?;
    a.and_reg64(8, address, 11)?;
    a.add_imm64(9, address, 256)?;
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
