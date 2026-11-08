//! The RNGD command schedule of one record: the static TUC command and
//! operand ring the card replays for the device operations of the record.
//!
//! A bulk memory operation becomes a `DMA_W` over the transfer engine and its
//! `WAIT`. An array, a matrix or the exponential becomes the `SETSFR` words of
//! its register plan, a `LOADSFR` of the Main image, an `EXEC` of the unit the
//! family runs on, and a `WAIT` of that EXEC. The image a run answers holds
//! the command words first and the operand words after, each little endian,
//! behind the count of each ring.

use ::alloc::vec::Vec;
use ::polytime_core::ir::{Gemm, Instruction, Register};

use crate::{
    arch::Arch,
    consts::{
        DMA_EMPTY, MAIN_BYTES, MAIN_SFR, MAIN_STRIDE, OPCODE_DMA, OPCODE_EXEC,
        OPCODE_LOAD, OPCODE_SET, OPCODE_WAIT, WAIT_DMA, WAIT_EXEC, WORD_WIDTH,
    },
};

/// The command and operand rings of a record under construction.
#[derive(Default)]
struct Schedule {
    commands: Vec<u32>,
    operands: Vec<u64>,
    /// The next DMA tag and the next SFR word offset.
    tag: u64,
    offset: u64,
}

/// Answers the command image of `body` on `arch`: the count of each ring, the
/// command words and the operand words.
pub(crate) fn image(arch: Arch, body: &[Instruction]) -> Vec<u8> {
    let mut schedule = Schedule::default();
    for instruction in body {
        schedule.encode(arch, instruction);
    }
    let mut image = Vec::new();
    // a record of base families alone runs on the PE core and writes no rows
    if schedule.commands.is_empty() && schedule.operands.is_empty() {
        return image;
    }
    let counts = [schedule.commands.len(), schedule.operands.len()];
    for count in counts {
        image.extend_from_slice(&(count as u32).to_le_bytes());
    }
    for word in schedule.commands {
        image.extend_from_slice(&word.to_le_bytes());
    }
    for word in schedule.operands {
        image.extend_from_slice(&word.to_le_bytes());
    }
    image
}

impl Schedule {
    /// Writes the command rows of one instruction: the device families write
    /// their engine rows, and every other instruction runs on the PE core and
    /// writes zero rows.
    fn encode(&mut self, arch: Arch, instruction: &Instruction) {
        match *instruction {
            Instruction::MemoryCopy { to, from, length } => {
                self.transfer(arch, &[to, from, length]);
            }
            Instruction::MemoryFill { to, value, length } => {
                self.transfer(arch, &[to, value, length]);
            }
            Instruction::Exp { to, from } => {
                self.unit(arch, arch.vector_mask(), &[to, from]);
            }
            Instruction::Map {
                to, from, count, ..
            } => {
                self.unit(arch, arch.vector_mask(), &[to, from, count]);
            }
            Instruction::Zip {
                to, a, b, count, ..
            } => {
                self.unit(arch, arch.vector_mask(), &[to, a, b, count]);
            }
            Instruction::Reduce {
                to, from, count, ..
            } => {
                self.unit(arch, arch.vector_mask(), &[to, from, count]);
            }
            Instruction::Dot { to, a, b, count } => {
                self.unit(arch, arch.vector_mask(), &[to, a, b, count]);
            }
            Instruction::Axpy { alpha, x, y, count } => {
                self.unit(arch, arch.vector_mask(), &[alpha, x, y, count]);
            }
            Instruction::Softmax {
                to, from, count, ..
            } => {
                self.unit(arch, arch.vector_mask(), &[to, from, count]);
            }
            Instruction::Gemm(ref gemm) => {
                let Gemm {
                    rows,
                    columns,
                    depth,
                    a,
                    b,
                    c,
                    ..
                } = *gemm;
                let plan = [
                    rows, columns, depth, a.address, a.stride, b.address,
                    b.stride, c.address, c.stride,
                ];
                self.unit(arch, arch.matrix_mask(), &plan);
            }
            _ => {}
        }
    }

    /// Writes the vector or matrix rows of an engine operation: a `SETSFR` of
    /// the slices the fetch stream spans, a `SETSFR` of each register of the
    /// plan, a `LOADSFR` of the Main image and an `EXEC` of `mask` with its
    /// `WAIT`.
    fn unit(&mut self, arch: Arch, mask: u16, plan: &[Register]) {
        self.set(u64::from(arch.slices()));
        for &register in plan {
            self.set(u64::from(register.index));
        }
        let image = (MAIN_SFR << 32) | ((MAIN_BYTES / WORD_WIDTH) << 24);
        let index = self.push_operand(image);
        self.commands.push((OPCODE_LOAD << 25) | (index << 19));
        self.commands.push((OPCODE_EXEC << 25) | u32::from(mask));
        self.commands
            .push((OPCODE_WAIT << 25) | (u32::from(WAIT_EXEC) << 16));
    }

    /// Writes the transfer rows of a bulk memory operation: a `DMA_W` whose
    /// slots carry the descriptor of the register plan to each fused engine of
    /// the cluster and a `WAIT` of its tag.
    fn transfer(&mut self, arch: Arch, plan: &[Register; 3]) {
        let tag = self.tag;
        self.tag += 1;
        let [to, from, length] = plan.map(|register| u64::from(register.index));
        let descriptor = to | (from << 12) | (length << 24) | (tag << 40);
        let engines = arch.cluster_pes();
        let mut command = OPCODE_DMA << 25;
        for (engine, shift) in (0..4).zip([19, 13, 7, 1]) {
            let slot = if engine < engines {
                descriptor
            } else {
                DMA_EMPTY
            };
            command |= (self.push_operand(slot) & 0x3f) << shift;
        }
        self.commands.push(command);
        let id = u16::try_from(tag).unwrap_or(u16::MAX);
        self.commands.push(
            (OPCODE_WAIT << 25) | (u32::from(WAIT_DMA) << 16) | u32::from(id),
        );
    }

    /// Writes one `SETSFR` of `value` into the next Main word.
    fn set(&mut self, value: u64) {
        let address = MAIN_SFR + MAIN_STRIDE + self.offset;
        self.offset += WORD_WIDTH;
        let value_index = self.push_operand(value);
        let address_index = self.push_operand((WORD_WIDTH << 32) | address);
        self.commands.push(
            (OPCODE_SET << 25)
                | ((value_index & 0x3f) << 19)
                | ((address_index & 0x3f) << 13),
        );
    }

    /// Pushes one operand cell and answers its index.
    fn push_operand(&mut self, value: u64) -> u32 {
        let index = self.operands.len() as u32;
        self.operands.push(value);
        index
    }
}
