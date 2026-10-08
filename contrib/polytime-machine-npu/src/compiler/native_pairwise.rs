//! Grouped BF16 two-by-two transforms executed by RNGD FP32 vector units.

use crate::compiler::{device::NativeDeviceTask, device_pairwise,
    device_vector::NativeBinaryConfiguration,
    isa::{Condition, Label, RngdAssembler, TucCommand, TucOperand, Width,
        TUC_YIELD_STACK_BYTES}};

const FRAME_BYTES: usize = 208;
pub const STACK_BYTES: usize = FRAME_BYTES + TUC_YIELD_STACK_BYTES;
pub const WORKSPACE_BYTES: u64 = device_pairwise::WORKSPACE_BYTES;

/// Integer RF slots. Input and output are BF16[group][2][pairs]; coefficients
/// are BF16[pairs][2][2], shared by every group.
#[derive(Clone, Copy, Debug)]
pub struct PairwiseArguments {
    pub input: u32,
    pub coefficients: u32,
    pub output: u32,
    pub pairs: u32,
    pub groups: u32,
}

pub fn emit_callable(arguments: PairwiseArguments, workspace: u64)
    -> Result<NativeDeviceTask, String>
{
    let mut a = RngdAssembler::new();
    let returned = a.label();
    let done = a.label();
    let batch = a.label();
    a.sub_imm64(31, 31, FRAME_BYTES as u16)?;
    for register in 19..=30_u8 {
        a.store(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    for (slot, local, pointer) in [
        (arguments.input, 96, true), (arguments.coefficients, 104, true),
        (arguments.output, 112, true), (arguments.pairs, 120, false),
        (arguments.groups, 128, false),
    ] {
        a.mov_imm64(1, u64::from(slot) * 8)?;
        a.add_reg64(1, 19, 1)?;
        a.load(Width::Dword, 1, 1, 0)?;
        if pointer { a.add_reg64(1, 20, 1)?; }
        a.store(Width::Dword, 1, 31, local)?;
    }
    a.mov_imm64(21, workspace)?;
    a.add_reg64(21, 20, 21)?;
    a.load(Width::Dword, 1, 31, 128)?;
    a.cmp_imm64(1, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.load(Width::Dword, 3, 31, 120)?;
    a.cmp_imm64(3, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.store(Width::Dword, 3, 31, 176)?;
    a.store(Width::Dword, 3, 31, 192)?;
    a.lsl_imm64(3, 3, 1)?;
    for (base, first, second) in [(96, 136, 144), (112, 152, 160)] {
        a.load(Width::Dword, 1, 31, base)?;
        a.store(Width::Dword, 1, 31, first)?;
        a.add_reg64(1, 1, 3)?;
        a.store(Width::Dword, 1, 31, second)?;
    }
    a.load(Width::Dword, 1, 31, 104)?;
    a.store(Width::Dword, 1, 31, 168)?;
    a.bind(batch)?;
    a.load(Width::Dword, 22, 31, 128)?;
    a.cmp_imm64(22, 0)?;
    a.b_cond(Condition::Eq, done)?;
    a.load(Width::Dword, 23, 31, 176)?;
    a.load(Width::Dword, 24, 31, 120)?;
    a.load(Width::Dword, 25, 31, 104)?;
    a.lsl_imm64(26, 24, 1)?;
    a.mov_imm64(29, 0)?;
    a.load(Width::Dword, 1, 31, 136)?;
    a.load(Width::Dword, 2, 31, 144)?;
    a.load(Width::Dword, 3, 31, 168)?;
    a.mov_imm64(4, 0)?;
    a.mov_imm64(30, 2)?;
    let pack = a.label();
    let packed_pair = a.label();
    let packed_group = a.label();
    let packed_batch = a.label();
    // Even groups with word-aligned values and packet-aligned coefficients
    // fill each packet's two pairs with one access per operand.
    let narrow_pack = a.label();
    let wide = a.label();
    let wide_group = a.label();
    for (register, mask) in [(24, 1), (1, 3)] {
        a.mov_imm64(5, mask)?;
        a.and_reg64(5, register, 5)?;
        a.cmp_imm64(5, 0)?;
        a.b_cond(Condition::Ne, narrow_pack)?;
    }
    a.orr_reg64(5, 3, 25)?;
    a.mov_imm64(6, 15)?;
    a.and_reg64(5, 5, 6)?;
    a.cmp_imm64(5, 0)?;
    a.b_cond(Condition::Ne, narrow_pack)?;
    a.bind(wide)?;
    for (load, packet) in [(0xbc40_4420, 0), (0xbc40_4440, 1)] {
        a.emit_word(load); // ldr s0, [x1|x2], #4
        a.emit_word(0x0e40_3800); // zip1 v0.4h, v0.4h, v0.4h
        a.emit_word(0x2e61_3800); // shll v0.4s, v0.4h, #16
        packet_address(&mut a, 6, packet, 4)?;
        a.emit_word(0x3d80_00c0); // str q0, [x6]
    }
    a.emit_word(0x3cc1_0461); // ldr q1, [x3], #16
    for (select, widen, store, packet) in [
        (0x4e41_1822, 0x2e61_3842, 0x3d80_00c2, 2), // uzp1 v2.8h; shll v2; str q2
        (0x4e41_5823, 0x2e61_3863, 0x3d80_00c3, 3), // uzp2 v3.8h; shll v3; str q3
    ] {
        a.emit_word(select);
        a.emit_word(widen);
        packet_address(&mut a, 6, packet, 4)?;
        a.emit_word(store);
    }
    a.add_imm64(4, 4, 32)?;
    a.sub_imm64(23, 23, 2)?;
    a.cmp_imm64(23, 0)?;
    a.b_cond(Condition::Ne, wide_group)?;
    a.mov_reg64(1, 2)?;
    a.add_reg64(2, 1, 26)?;
    a.mov_reg64(3, 25)?;
    a.mov_reg64(23, 24)?;
    a.sub_imm64(22, 22, 1)?;
    a.bind(wide_group)?;
    a.add_imm64(29, 29, 2)?;
    a.cmp_imm64(29, device_pairwise::BATCH_PAIRS as u16)?;
    a.b_cond(Condition::Eq, packed_batch)?;
    a.cmp_imm64(22, 0)?;
    a.b_cond(Condition::Ne, wide)?;
    a.b(packed_batch)?;
    a.bind(narrow_pack)?;
    a.bind(pack)?;
    for (input, packet) in [(1, 0), (2, 1)] {
        a.load(Width::Half, 5, input, 0)?;
        a.lsl_imm64(5, 5, 16)?;
        packet_address(&mut a, 6, packet, 4)?;
        a.store(Width::Word, 5, 6, 0)?;
        a.store(Width::Word, 5, 6, 4)?;
    }
    for (packet, coefficient) in [(2, 0), (3, 2)] {
        packet_address(&mut a, 6, packet, 4)?;
        for (source, destination) in [(coefficient, 0), (coefficient + 4, 4)] {
            a.load(Width::Half, 5, 3, source)?;
            a.lsl_imm64(5, 5, 16)?;
            a.store(Width::Word, 5, 6, destination)?;
        }
    }
    a.add_imm64(1, 1, 2)?;
    a.add_imm64(2, 2, 2)?;
    a.add_imm64(3, 3, 8)?;
    a.add_imm64(4, 4, 8)?;
    a.sub_imm64(30, 30, 1)?;
    a.cmp_imm64(30, 0)?;
    a.b_cond(Condition::Ne, packed_pair)?;
    a.add_imm64(4, 4, 16)?;
    a.mov_imm64(30, 2)?;
    a.bind(packed_pair)?;
    a.sub_imm64(23, 23, 1)?;
    a.cmp_imm64(23, 0)?;
    a.b_cond(Condition::Ne, packed_group)?;
    // Continue directly into the next group while the packet still has room.
    a.mov_reg64(1, 2)?;
    a.add_reg64(2, 1, 26)?;
    a.mov_reg64(3, 25)?;
    a.mov_reg64(23, 24)?;
    a.sub_imm64(22, 22, 1)?;
    a.bind(packed_group)?;
    a.add_imm64(29, 29, 1)?;
    a.cmp_imm64(29, device_pairwise::BATCH_PAIRS as u16)?;
    a.b_cond(Condition::Eq, packed_batch)?;
    a.cmp_imm64(22, 0)?;
    a.b_cond(Condition::Ne, pack)?;
    a.bind(packed_batch)?;
    for (register, local) in [(1, 136), (2, 144), (3, 168),
        (22, 128), (23, 176), (29, 184)] {
        a.store(Width::Dword, register, 31, local)?;
    }
    a.dsb_sy();
    for configuration in device_pairwise::configuration()? {
        append_pass(&mut a, configuration, returned)?;
    }
    a.dsb_sy();
    a.mov_reg64(1, 21)?;
    a.load(Width::Dword, 2, 31, 152)?;
    a.load(Width::Dword, 3, 31, 160)?;
    a.load(Width::Dword, 29, 31, 184)?;
    a.load(Width::Dword, 23, 31, 192)?;
    a.load(Width::Dword, 24, 31, 120)?;
    a.lsl_imm64(26, 24, 1)?;
    a.mov_imm64(30, 2)?;
    let unpack = a.label();
    let unpacked_pair = a.label();
    let unpacked_group = a.label();
    let unpacked_all = a.label();
    let narrow_unpack = a.label();
    let wide_unpack = a.label();
    let wide_unpacked_group = a.label();
    for (register, mask) in [(24, 1), (29, 1), (2, 3)] {
        a.mov_imm64(5, mask)?;
        a.and_reg64(5, register, 5)?;
        a.cmp_imm64(5, 0)?;
        a.b_cond(Condition::Ne, narrow_unpack)?;
    }
    a.bind(wide_unpack)?;
    a.emit_word(0xfc42_0420); // ldr d0, [x1], #32
    a.emit_word(0x0e40_1801); // uzp1 v1.4h, v0.4h, v0.4h
    a.emit_word(0x0e40_5802); // uzp2 v2.4h, v0.4h, v0.4h
    a.emit_word(0xbc00_4441); // str s1, [x2], #4
    a.emit_word(0xbc00_4462); // str s2, [x3], #4
    a.sub_imm64(23, 23, 2)?;
    a.cmp_imm64(23, 0)?;
    a.b_cond(Condition::Ne, wide_unpacked_group)?;
    a.mov_reg64(2, 3)?;
    a.add_reg64(3, 2, 26)?;
    a.mov_reg64(23, 24)?;
    a.bind(wide_unpacked_group)?;
    a.sub_imm64(29, 29, 2)?;
    a.cmp_imm64(29, 0)?;
    a.b_cond(Condition::Ne, wide_unpack)?;
    a.b(unpacked_all)?;
    a.bind(narrow_unpack)?;
    a.bind(unpack)?;
    a.load(Width::Half, 4, 1, 0)?;
    a.load(Width::Half, 5, 1, 2)?;
    a.store(Width::Half, 4, 2, 0)?;
    a.store(Width::Half, 5, 3, 0)?;
    a.add_imm64(1, 1, 4)?;
    a.add_imm64(2, 2, 2)?;
    a.add_imm64(3, 3, 2)?;
    a.sub_imm64(30, 30, 1)?;
    a.cmp_imm64(30, 0)?;
    a.b_cond(Condition::Ne, unpacked_pair)?;
    a.add_imm64(1, 1, 24)?;
    a.mov_imm64(30, 2)?;
    a.bind(unpacked_pair)?;
    a.sub_imm64(23, 23, 1)?;
    a.cmp_imm64(23, 0)?;
    a.b_cond(Condition::Ne, unpacked_group)?;
    a.mov_reg64(2, 3)?;
    a.add_reg64(3, 2, 26)?;
    a.mov_reg64(23, 24)?;
    a.bind(unpacked_group)?;
    a.sub_imm64(29, 29, 1)?;
    a.cmp_imm64(29, 0)?;
    a.b_cond(Condition::Ne, unpack)?;
    a.bind(unpacked_all)?;
    a.store(Width::Dword, 2, 31, 152)?;
    a.store(Width::Dword, 3, 31, 160)?;
    a.store(Width::Dword, 23, 31, 192)?;
    a.b(batch)?;
    a.bind(done)?;
    a.mov_imm64(0, 0)?;
    a.bind(returned)?;
    for register in 19..=30_u8 {
        a.load(Width::Dword, register, 31, u32::from(register - 19) * 8)?;
    }
    a.add_imm64(31, 31, FRAME_BYTES as u16)?;
    a.ret(30)?;
    Ok(NativeDeviceTask { bytes: a.finish()?, required_load_alignment: 256 })
}

fn packet_address(a: &mut RngdAssembler, into: u8, packet: u64, offset: u8)
    -> Result<(), String>
{
    a.mov_imm64(into, packet * device_pairwise::PACKET_SPAN)?;
    a.add_reg64(into, 21, into)?;
    a.add_reg64(into, into, offset)
}

fn append_pass(a: &mut RngdAssembler, configuration: NativeBinaryConfiguration,
    returned: Label) -> Result<(), String>
{
    let entry = a.label();
    a.b(entry)?;
    let descriptors = configuration.dma.iter()
        .map(|dma| a.append_data_aligned(&dma.encode(), 256))
        .collect::<Result<Vec<_>, _>>()?;
    let main = a.append_data_aligned(configuration.main_sfr.bytes(), 16)?;
    a.bind(entry)?;
    for (index, ((label, dma), register)) in descriptors.into_iter()
        .zip(configuration.dma).zip([25, 26, 27, 28]).enumerate() {
        a.adr(register, label)?;
        let (offset, field) = if index == 3 {
            (dma.destination_base, 24)
        } else { (dma.source_base, 16) };
        a.mov_imm64(1, offset)?;
        a.add_reg64(1, 21, 1)?;
        a.store(Width::Dword, 1, register, field)?;
        clean_descriptor(a, register)?;
    }
    a.adr(24, main)?;
    a.mov_imm64(29, 0xff_1000_a500_0000)?;
    a.orr_reg64(24, 24, 29)?;
    a.begin_tuc_queue_with_timeout(11, 12, 13, 16, Some(returned))?;
    let imm = TucOperand::Immediate;
    let reg = TucOperand::Register;
    let empty = [imm(0); 4];
    let dma = TucCommand::dma_w([0, 1, 2, 3])?;
    let wait = TucCommand::wait(false, 1, 0);
    let dma_args = |register| [reg(register), imm(0xffff_ffff),
        imm(0xffff_ffff), imm(0xffff_ffff)];
    let commands = [
        (dma, dma_args(27)), (wait, empty),
        (dma, dma_args(25)), (wait, empty),
        (dma, dma_args(26)), (wait, empty),
        (TucCommand::registers(13, [0, 1, 2, 3], false)?,
            configuration.vrf_load.map(imm)),
        // Complete the Sub-context VRF write before its Main-context reader.
        (TucCommand::wait(true, 0, 0), empty),
        (TucCommand::registers(4, [0; 4], false)?,
            [reg(24), imm(0), imm(0), imm(0)]),
        (TucCommand::execute(false, 0, 0x2b), empty),
        (TucCommand::wait(false, 0, 0), empty),
        (dma, dma_args(28)), (wait, empty),
    ];
    a.dsb_sy();
    a.submit_tuc_batch_with_completion(&commands, 11, [12, 13, 14, 15],
        Some(returned))
}

fn clean_descriptor(a: &mut RngdAssembler, address: u8) -> Result<(), String> {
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
