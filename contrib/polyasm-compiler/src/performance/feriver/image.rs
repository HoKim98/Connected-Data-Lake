use crate::performance::feriver::{FeriverWorkload, RV32_MEMORY_BYTES};

const MAX_PROGRAM_WORDS: usize = 192;
const MD5_OUTPUT: usize = 768;
const QSORT_DATA: usize = 128;
const SSORT_ARRAY: usize = 64;

const EBREAK: u32 = 0x0010_0073;

/// One fixed-memory RV32I workload image consumed by both execution models.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FeriverProgram {
    code: [u32; MAX_PROGRAM_WORDS],
    code_len: usize,
    expected: Expected,
    memory: [u8; RV32_MEMORY_BYTES],
    workload: FeriverWorkload,
}

impl FeriverProgram {
    pub(super) fn new(workload: FeriverWorkload) -> Self {
        match workload {
            FeriverWorkload::Md5 => md5(),
            FeriverWorkload::Qsort => qsort(),
            FeriverWorkload::Ssort => ssort(),
        }
    }

    /// Returns the raw little-endian RV32I instruction words.
    #[inline]
    pub fn instructions(&self) -> &[u32] {
        &self.code[..self.code_len]
    }

    /// Returns the immutable initial data-memory image.
    #[inline]
    pub fn initial_memory(&self) -> &[u8; RV32_MEMORY_BYTES] {
        &self.memory
    }

    /// Returns the workload represented by this machine-code image.
    #[inline]
    pub const fn workload(&self) -> FeriverWorkload {
        self.workload
    }

    /// Validates the algorithm-specific result left by a completed model.
    #[inline]
    pub fn validates(&self, memory: &[u8; RV32_MEMORY_BYTES]) -> bool {
        self.expected.validates(memory)
    }

    #[inline]
    pub(crate) fn instruction(&self, pc: u32) -> Option<u32> {
        if pc & 3 != 0 {
            return None;
        }
        self.instructions().get(pc as usize / 4).copied()
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Expected {
    Md5([u32; 4]),
    Qsort([u32; 8]),
    Ssort([u32; 6]),
}

impl Expected {
    fn validates(self, memory: &[u8; RV32_MEMORY_BYTES]) -> bool {
        match self {
            Self::Md5(expected) => words(memory, MD5_OUTPUT, &expected),
            Self::Qsort(expected) => words(memory, QSORT_DATA, &expected),
            Self::Ssort(expected) => words(memory, SSORT_ARRAY, &expected),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Assembler {
    code: [u32; MAX_PROGRAM_WORDS],
    len: usize,
}

impl Assembler {
    const fn new() -> Self {
        Self {
            code: [0; MAX_PROGRAM_WORDS],
            len: 0,
        }
    }

    #[inline]
    fn add(&mut self, rd: u8, rs1: u8, rs2: u8) {
        self.emit(r_type(0x00, rs2, rs1, 0x0, rd));
    }

    #[inline]
    fn addi(&mut self, rd: u8, rs1: u8, immediate: i32) {
        self.emit(i_type(immediate, rs1, 0x0, rd, 0x13));
    }

    #[inline]
    fn and(&mut self, rd: u8, rs1: u8, rs2: u8) {
        self.emit(r_type(0x00, rs2, rs1, 0x7, rd));
    }

    #[inline]
    fn andi(&mut self, rd: u8, rs1: u8, immediate: i32) {
        self.emit(i_type(immediate, rs1, 0x7, rd, 0x13));
    }

    fn branch(&mut self, funct3: u32, rs1: u8, rs2: u8) -> usize {
        let at = self.len;
        self.emit(b_type(0, rs2, rs1, funct3));
        at
    }

    #[inline]
    fn ebreak(&mut self) {
        self.emit(EBREAK);
    }

    fn emit(&mut self, instruction: u32) {
        assert!(self.len < self.code.len());
        self.code[self.len] = instruction;
        self.len += 1;
    }

    #[inline]
    const fn label(&self) -> usize {
        self.len
    }

    fn jal(&mut self) -> usize {
        let at = self.len;
        self.emit(j_type(0, 0));
        at
    }

    #[inline]
    fn lbu(&mut self, rd: u8, rs1: u8, immediate: i32) {
        self.emit(i_type(immediate, rs1, 0x4, rd, 0x03));
    }

    fn li(&mut self, rd: u8, value: u32) {
        if value <= 0x7ff || value >= 0xffff_f800 {
            self.addi(rd, 0, value as i32);
            return;
        }
        let upper = value.wrapping_add(0x800) & 0xffff_f000;
        self.emit(u_type(upper, rd, 0x37));
        self.addi(rd, rd, value.wrapping_sub(upper) as i32);
    }

    #[inline]
    fn lw(&mut self, rd: u8, rs1: u8, immediate: i32) {
        self.emit(i_type(immediate, rs1, 0x2, rd, 0x03));
    }

    #[inline]
    fn or(&mut self, rd: u8, rs1: u8, rs2: u8) {
        self.emit(r_type(0x00, rs2, rs1, 0x6, rd));
    }

    fn patch_branch(&mut self, at: usize, target: usize) {
        let instruction = self.code[at];
        let offset = (target as i32 - at as i32) * 4;
        self.code[at] = b_type(
            offset,
            ((instruction >> 20) & 0x1f) as u8,
            ((instruction >> 15) & 0x1f) as u8,
            (instruction >> 12) & 0x7,
        );
    }

    fn patch_jal(&mut self, at: usize, target: usize) {
        let rd = ((self.code[at] >> 7) & 0x1f) as u8;
        self.code[at] = j_type((target as i32 - at as i32) * 4, rd);
    }

    #[inline]
    fn sll(&mut self, rd: u8, rs1: u8, rs2: u8) {
        self.emit(r_type(0x00, rs2, rs1, 0x1, rd));
    }

    #[inline]
    fn slli(&mut self, rd: u8, rs1: u8, amount: u8) {
        self.emit(i_type(i32::from(amount), rs1, 0x1, rd, 0x13));
    }

    #[inline]
    fn srl(&mut self, rd: u8, rs1: u8, rs2: u8) {
        self.emit(r_type(0x00, rs2, rs1, 0x5, rd));
    }

    #[inline]
    fn sub(&mut self, rd: u8, rs1: u8, rs2: u8) {
        self.emit(r_type(0x20, rs2, rs1, 0x0, rd));
    }

    #[inline]
    fn sw(&mut self, rs2: u8, rs1: u8, immediate: i32) {
        self.emit(s_type(immediate, rs2, rs1, 0x2));
    }

    #[inline]
    fn xor(&mut self, rd: u8, rs1: u8, rs2: u8) {
        self.emit(r_type(0x00, rs2, rs1, 0x4, rd));
    }

    #[inline]
    fn xori(&mut self, rd: u8, rs1: u8, immediate: i32) {
        self.emit(i_type(immediate, rs1, 0x4, rd, 0x13));
    }
}

fn md5() -> FeriverProgram {
    let mut assembler = Assembler::new();
    assembler.li(1, 0);
    assembler.li(2, 256);
    assembler.li(3, 512);
    assembler.li(4, 0x6745_2301);
    assembler.li(5, 0xefcd_ab89);
    assembler.li(6, 0x98ba_dcfe);
    assembler.li(7, 0x1032_5476);
    assembler.li(8, 0);

    let loop_label = assembler.label();
    assembler.addi(20, 0, 16);
    let first = assembler.branch(0x6, 8, 20);
    assembler.addi(20, 0, 32);
    let second = assembler.branch(0x6, 8, 20);
    assembler.addi(20, 0, 48);
    let third = assembler.branch(0x6, 8, 20);
    let fourth_jump = assembler.jal();

    let first_label = assembler.label();
    assembler.and(9, 5, 6);
    assembler.xori(11, 5, -1);
    assembler.and(11, 11, 7);
    assembler.or(9, 9, 11);
    assembler.addi(10, 8, 0);
    let first_round = assembler.jal();

    let second_label = assembler.label();
    assembler.and(9, 7, 5);
    assembler.xori(11, 7, -1);
    assembler.and(11, 11, 6);
    assembler.or(9, 9, 11);
    assembler.slli(10, 8, 2);
    assembler.add(10, 10, 8);
    assembler.addi(10, 10, 1);
    assembler.andi(10, 10, 15);
    let second_round = assembler.jal();

    let third_label = assembler.label();
    assembler.xor(9, 5, 6);
    assembler.xor(9, 9, 7);
    assembler.slli(10, 8, 1);
    assembler.add(10, 10, 8);
    assembler.addi(10, 10, 5);
    assembler.andi(10, 10, 15);
    let third_round = assembler.jal();

    let fourth_label = assembler.label();
    assembler.xori(11, 7, -1);
    assembler.or(9, 5, 11);
    assembler.xor(9, 6, 9);
    assembler.slli(10, 8, 3);
    assembler.sub(10, 10, 8);
    assembler.andi(10, 10, 15);

    let round_label = assembler.label();
    assembler.addi(12, 7, 0);
    assembler.addi(7, 6, 0);
    assembler.addi(6, 5, 0);
    assembler.add(13, 4, 9);
    assembler.slli(14, 8, 2);
    assembler.add(15, 2, 14);
    assembler.lw(15, 15, 0);
    assembler.add(13, 13, 15);
    assembler.slli(14, 10, 2);
    assembler.add(16, 1, 14);
    assembler.lw(16, 16, 0);
    assembler.add(13, 13, 16);
    assembler.add(17, 3, 8);
    assembler.lbu(17, 17, 0);
    assembler.sll(18, 13, 17);
    assembler.addi(19, 0, 32);
    assembler.sub(19, 19, 17);
    assembler.srl(19, 13, 19);
    assembler.or(18, 18, 19);
    assembler.add(5, 5, 18);
    assembler.addi(4, 12, 0);
    assembler.addi(8, 8, 1);
    assembler.addi(20, 0, 64);
    let repeat = assembler.branch(0x6, 8, 20);

    assembler.li(20, 0x6745_2301);
    assembler.add(4, 4, 20);
    assembler.li(20, 0xefcd_ab89);
    assembler.add(5, 5, 20);
    assembler.li(20, 0x98ba_dcfe);
    assembler.add(6, 6, 20);
    assembler.li(20, 0x1032_5476);
    assembler.add(7, 7, 20);
    assembler.li(20, MD5_OUTPUT as u32);
    assembler.sw(4, 20, 0);
    assembler.sw(5, 20, 4);
    assembler.sw(6, 20, 8);
    assembler.sw(7, 20, 12);
    assembler.ebreak();

    assembler.patch_branch(first, first_label);
    assembler.patch_branch(second, second_label);
    assembler.patch_branch(third, third_label);
    assembler.patch_jal(fourth_jump, fourth_label);
    assembler.patch_jal(first_round, round_label);
    assembler.patch_jal(second_round, round_label);
    assembler.patch_jal(third_round, round_label);
    assembler.patch_branch(repeat, loop_label);

    let mut memory = [0_u8; RV32_MEMORY_BYTES];
    memory[..4].copy_from_slice(b"abc\x80");
    memory[56..64].copy_from_slice(&24_u64.to_le_bytes());
    for (index, value) in MD5_K.iter().copied().enumerate() {
        write_word(&mut memory, 256 + index * 4, value);
    }
    memory[512..576].copy_from_slice(&MD5_SHIFTS);
    FeriverProgram {
        code: assembler.code,
        code_len: assembler.len,
        expected: Expected::Md5([
            0x9850_0190,
            0xb04f_d23c,
            0x7d3f_96d6,
            0x727f_e128,
        ]),
        memory,
        workload: FeriverWorkload::Md5,
    }
}

fn qsort() -> FeriverProgram {
    let mut assembler = Assembler::new();
    assembler.li(1, QSORT_DATA as u32);
    assembler.li(2, 256);
    assembler.li(3, 1);
    assembler.sw(0, 2, 0);
    assembler.li(4, 7);
    assembler.sw(4, 2, 4);

    let loop_label = assembler.label();
    let done = assembler.branch(0x0, 3, 0);
    assembler.addi(3, 3, -1);
    assembler.slli(10, 3, 3);
    assembler.add(10, 2, 10);
    assembler.lw(4, 10, 0);
    assembler.lw(5, 10, 4);
    let trivial = assembler.branch(0x7, 4, 5);
    assembler.slli(10, 5, 2);
    assembler.add(10, 1, 10);
    assembler.lw(6, 10, 0);
    assembler.addi(7, 4, 0);
    assembler.addi(8, 4, 0);

    let partition_label = assembler.label();
    let partition_done = assembler.branch(0x7, 8, 5);
    assembler.slli(10, 8, 2);
    assembler.add(10, 1, 10);
    assembler.lw(9, 10, 0);
    let next = assembler.branch(0x7, 9, 6);
    assembler.slli(12, 7, 2);
    assembler.add(12, 1, 12);
    assembler.lw(11, 12, 0);
    assembler.sw(9, 12, 0);
    assembler.sw(11, 10, 0);
    assembler.addi(7, 7, 1);
    let next_label = assembler.label();
    assembler.addi(8, 8, 1);
    let partition_repeat = assembler.jal();

    let partition_done_label = assembler.label();
    assembler.slli(12, 7, 2);
    assembler.add(12, 1, 12);
    assembler.lw(11, 12, 0);
    assembler.slli(10, 5, 2);
    assembler.add(10, 1, 10);
    assembler.sw(6, 12, 0);
    assembler.sw(11, 10, 0);

    let skip_left = assembler.branch(0x0, 4, 7);
    assembler.slli(10, 3, 3);
    assembler.add(10, 2, 10);
    assembler.sw(4, 10, 0);
    assembler.addi(11, 7, -1);
    assembler.sw(11, 10, 4);
    assembler.addi(3, 3, 1);
    let skip_left_label = assembler.label();

    let skip_right = assembler.branch(0x7, 7, 5);
    assembler.slli(10, 3, 3);
    assembler.add(10, 2, 10);
    assembler.addi(11, 7, 1);
    assembler.sw(11, 10, 0);
    assembler.sw(5, 10, 4);
    assembler.addi(3, 3, 1);
    let skip_right_label = assembler.label();
    let repeat = assembler.jal();

    let done_label = assembler.label();
    assembler.ebreak();

    assembler.patch_branch(done, done_label);
    assembler.patch_branch(trivial, loop_label);
    assembler.patch_branch(partition_done, partition_done_label);
    assembler.patch_branch(next, next_label);
    assembler.patch_jal(partition_repeat, partition_label);
    assembler.patch_branch(skip_left, skip_left_label);
    assembler.patch_branch(skip_right, skip_right_label);
    assembler.patch_jal(repeat, loop_label);

    let input = [9, 1, 8, 2, 7, 3, 6, 4];
    let mut memory = [0_u8; RV32_MEMORY_BYTES];
    for (index, value) in input.iter().copied().enumerate() {
        write_word(&mut memory, QSORT_DATA + index * 4, value);
    }
    FeriverProgram {
        code: assembler.code,
        code_len: assembler.len,
        expected: Expected::Qsort([1, 2, 3, 4, 6, 7, 8, 9]),
        memory,
        workload: FeriverWorkload::Qsort,
    }
}

fn ssort() -> FeriverProgram {
    let mut assembler = Assembler::new();
    assembler.li(1, 0);
    assembler.li(2, SSORT_ARRAY as u32);
    assembler.li(3, 6);
    assembler.li(4, 1);

    let outer_label = assembler.label();
    let done = assembler.branch(0x7, 4, 3);
    assembler.slli(13, 4, 2);
    assembler.add(13, 2, 13);
    assembler.lw(5, 13, 0);
    assembler.addi(6, 4, 0);

    let compare_label = assembler.label();
    let empty = assembler.branch(0x0, 6, 0);
    assembler.addi(7, 6, -1);
    assembler.slli(13, 7, 2);
    assembler.add(13, 2, 13);
    assembler.lw(8, 13, 0);
    assembler.add(9, 1, 8);
    assembler.add(10, 1, 5);

    let lexical_label = assembler.label();
    assembler.lbu(11, 9, 0);
    assembler.lbu(12, 10, 0);
    let shift = assembler.branch(0x6, 12, 11);
    let ordered = assembler.branch(0x6, 11, 12);
    let equal = assembler.branch(0x0, 11, 0);
    assembler.addi(9, 9, 1);
    assembler.addi(10, 10, 1);
    let lexical_repeat = assembler.jal();

    let shift_label = assembler.label();
    assembler.slli(13, 6, 2);
    assembler.add(13, 2, 13);
    assembler.sw(8, 13, 0);
    assembler.addi(6, 6, -1);
    let compare_repeat = assembler.jal();

    let insert_label = assembler.label();
    assembler.slli(13, 6, 2);
    assembler.add(13, 2, 13);
    assembler.sw(5, 13, 0);
    assembler.addi(4, 4, 1);
    let outer_repeat = assembler.jal();
    let done_label = assembler.label();
    assembler.ebreak();

    assembler.patch_branch(done, done_label);
    assembler.patch_branch(empty, insert_label);
    assembler.patch_branch(shift, shift_label);
    assembler.patch_branch(ordered, insert_label);
    assembler.patch_branch(equal, insert_label);
    assembler.patch_jal(lexical_repeat, lexical_label);
    assembler.patch_jal(compare_repeat, compare_label);
    assembler.patch_jal(outer_repeat, outer_label);

    let mut memory = [0_u8; RV32_MEMORY_BYTES];
    memory[..7].copy_from_slice(b"banana\0");
    for value in 0..6 {
        write_word(&mut memory, SSORT_ARRAY + value * 4, value as u32);
    }
    FeriverProgram {
        code: assembler.code,
        code_len: assembler.len,
        expected: Expected::Ssort([5, 3, 1, 0, 4, 2]),
        memory,
        workload: FeriverWorkload::Ssort,
    }
}

fn words(memory: &[u8], offset: usize, expected: &[u32]) -> bool {
    expected.iter().copied().enumerate().all(|(index, value)| {
        let start = offset + index * 4;
        memory
            .get(start..start + 4)
            .is_some_and(|bytes| bytes == value.to_le_bytes())
    })
}

#[inline]
fn write_word(memory: &mut [u8], offset: usize, value: u32) {
    memory[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

const fn b_type(immediate: i32, rs2: u8, rs1: u8, funct3: u32) -> u32 {
    let immediate = immediate as u32;
    ((immediate >> 12) & 0x1) << 31
        | ((immediate >> 5) & 0x3f) << 25
        | (rs2 as u32) << 20
        | (rs1 as u32) << 15
        | funct3 << 12
        | ((immediate >> 1) & 0xf) << 8
        | ((immediate >> 11) & 0x1) << 7
        | 0x63
}

const fn i_type(
    immediate: i32,
    rs1: u8,
    funct3: u32,
    rd: u8,
    opcode: u32,
) -> u32 {
    ((immediate as u32) & 0xfff) << 20
        | (rs1 as u32) << 15
        | funct3 << 12
        | (rd as u32) << 7
        | opcode
}

const fn j_type(immediate: i32, rd: u8) -> u32 {
    let immediate = immediate as u32;
    ((immediate >> 20) & 0x1) << 31
        | ((immediate >> 1) & 0x3ff) << 21
        | ((immediate >> 11) & 0x1) << 20
        | ((immediate >> 12) & 0xff) << 12
        | (rd as u32) << 7
        | 0x6f
}

const fn r_type(funct7: u32, rs2: u8, rs1: u8, funct3: u32, rd: u8) -> u32 {
    funct7 << 25
        | (rs2 as u32) << 20
        | (rs1 as u32) << 15
        | funct3 << 12
        | (rd as u32) << 7
        | 0x33
}

const fn s_type(immediate: i32, rs2: u8, rs1: u8, funct3: u32) -> u32 {
    let immediate = immediate as u32;
    ((immediate >> 5) & 0x7f) << 25
        | (rs2 as u32) << 20
        | (rs1 as u32) << 15
        | funct3 << 12
        | (immediate & 0x1f) << 7
        | 0x23
}

#[inline]
const fn u_type(immediate: u32, rd: u8, opcode: u32) -> u32 {
    immediate & 0xffff_f000 | (rd as u32) << 7 | opcode
}

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

const MD5_SHIFTS: [u8; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4,
    11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6,
    10, 15, 21,
];

#[cfg(test)]
mod tests {
    use crate::performance::feriver::image::{FeriverWorkload, MD5_OUTPUT};

    #[test]
    fn images_are_real_rv32i_words_with_a_halt_instruction() {
        for workload in [
            FeriverWorkload::Ssort,
            FeriverWorkload::Qsort,
            FeriverWorkload::Md5,
        ] {
            let program = workload.program();
            assert!(program.instructions().len() > 20);
            assert_eq!(program.instructions().last(), Some(&0x0010_0073));
            assert!(program.instructions().iter().all(|word| word & 3 == 3));
        }
        assert_eq!(MD5_OUTPUT & 3, 0);
    }
}
