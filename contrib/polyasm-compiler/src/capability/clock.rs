extern crate alloc;

use alloc::{vec, vec::Vec};

pub use polyasm_format::board::InstructionClass;
use polyasm_format::board::{FpgaBoard, INSTRUCTION_CLASS_COUNT};

use crate::{
    error::{Error, ErrorKind, Result},
    graph::{BlockId, Function},
};

use super::FunctionCfg;

/// A static, predictable target clock description.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct MachineClockHint {
    clock_hz: u64,
    cycles: [Option<u16>; INSTRUCTION_CLASS_COUNT],
}

impl MachineClockHint {
    /// Creates an empty clock table.
    #[inline]
    pub const fn new(clock_hz: u64) -> Self {
        Self {
            clock_hz,
            cycles: [None; INSTRUCTION_CLASS_COUNT],
        }
    }

    /// Creates the exact immutable timing hint for one registered FPGA board.
    #[inline]
    pub const fn from_fpga_board(board: &FpgaBoard) -> Self {
        Self {
            clock_hz: board.clock_hz(),
            cycles: [
                Some(board.cycles(InstructionClass::Constant)),
                Some(board.cycles(InstructionClass::Integer)),
                Some(board.cycles(InstructionClass::Float)),
                Some(board.cycles(InstructionClass::Compare)),
                Some(board.cycles(InstructionClass::Memory)),
                Some(board.cycles(InstructionClass::Atomic)),
                Some(board.cycles(InstructionClass::Control)),
                Some(board.cycles(InstructionClass::Call)),
            ],
        }
    }

    /// Returns the board clock rate.
    #[inline]
    pub const fn clock_hz(&self) -> u64 {
        self.clock_hz
    }

    /// Returns whether this hint exactly equals one registered board ABI.
    #[inline]
    pub const fn matches_fpga_board(&self, board: &FpgaBoard) -> bool {
        self.clock_hz == board.clock_hz()
            && matches!(
                self.cycles(InstructionClass::Constant),
                Some(cycles) if cycles == board.cycles(InstructionClass::Constant)
            )
            && matches!(
                self.cycles(InstructionClass::Integer),
                Some(cycles) if cycles == board.cycles(InstructionClass::Integer)
            )
            && matches!(
                self.cycles(InstructionClass::Float),
                Some(cycles) if cycles == board.cycles(InstructionClass::Float)
            )
            && matches!(
                self.cycles(InstructionClass::Compare),
                Some(cycles) if cycles == board.cycles(InstructionClass::Compare)
            )
            && matches!(
                self.cycles(InstructionClass::Memory),
                Some(cycles) if cycles == board.cycles(InstructionClass::Memory)
            )
            && matches!(
                self.cycles(InstructionClass::Atomic),
                Some(cycles) if cycles == board.cycles(InstructionClass::Atomic)
            )
            && matches!(
                self.cycles(InstructionClass::Control),
                Some(cycles) if cycles == board.cycles(InstructionClass::Control)
            )
            && matches!(
                self.cycles(InstructionClass::Call),
                Some(cycles) if cycles == board.cycles(InstructionClass::Call)
            )
    }

    /// Returns the cycle count for an instruction class.
    #[inline]
    pub const fn cycles(&self, class: InstructionClass) -> Option<u16> {
        self.cycles[class as usize]
    }

    /// Sets the cycle count for an instruction class.
    #[inline]
    pub const fn with_cycles(
        mut self,
        class: InstructionClass,
        cycles: u16,
    ) -> Self {
        self.cycles[class as usize] = Some(cycles);
        self
    }
}

/// Inputs to static function analysis.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct AnalysisHints {
    pub machine_clock: Option<MachineClockHint>,
}

pub(super) fn charge(
    block_cycles: &mut Option<Vec<u64>>,
    block: usize,
    cycles: Option<u16>,
) -> Result<()> {
    let Some(cycles) = cycles else {
        *block_cycles = None;
        return Ok(());
    };
    let Some(block_cycles) = block_cycles else {
        return Ok(());
    };
    block_cycles[block] = block_cycles[block]
        .checked_add(u64::from(cycles))
        .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
    Ok(())
}

pub(super) fn static_bound(
    function: &Function,
    cfg: &FunctionCfg,
    block_cycles: Option<Vec<u64>>,
) -> Result<Option<u64>> {
    let Some(block_cycles) = block_cycles else {
        return Ok(None);
    };
    let mut multipliers = vec![1_u64; function.blocks.len()];
    for &(from, header) in cfg.back_edges() {
        let Some(bound) = function.blocks[from as usize]
            .loop_bound
            .filter(|&bound| bound != 0)
        else {
            return Ok(None);
        };
        for (block, member) in
            natural_loop(from, header, cfg, function.blocks.len())
                .into_iter()
                .enumerate()
        {
            if member {
                multipliers[block] = multipliers[block]
                    .checked_mul(bound)
                    .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
            }
        }
    }
    let mut total = 0_u64;
    for (block, (&cycles, multiplier)) in
        block_cycles.iter().zip(multipliers).enumerate()
    {
        if cfg.is_reachable(block as BlockId) {
            total = cycles
                .checked_mul(multiplier)
                .and_then(|cycles| total.checked_add(cycles))
                .ok_or(Error::new(ErrorKind::ArithmeticOverflow))?;
        }
    }
    Ok(Some(total))
}

fn natural_loop(
    from: BlockId,
    header: BlockId,
    cfg: &FunctionCfg,
    block_count: usize,
) -> Vec<bool> {
    let mut members = vec![false; block_count];
    members[header as usize] = true;
    members[from as usize] = true;
    let mut stack = if from == header {
        Vec::new()
    } else {
        vec![from]
    };
    while let Some(block) = stack.pop() {
        for &predecessor in cfg.predecessors(block) {
            if !members[predecessor as usize] {
                members[predecessor as usize] = true;
                stack.push(predecessor);
            }
        }
    }
    members
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{InstructionClass, MachineClockHint, charge, static_bound};
    use crate::{
        capability::cfg,
        graph::{BasicBlock, Function, Instruction, Signature, Terminator},
    };

    #[test]
    fn missing_class_invalidates_the_whole_schedule() {
        let mut cycles = Some(vec![0]);
        charge(&mut cycles, 0, None).unwrap();
        assert_eq!(cycles, None);
    }

    #[test]
    fn applies_a_loop_bound_to_the_natural_loop() {
        let mut function = Function::new("loop", Signature::default());
        function.blocks.push(
            BasicBlock::new(vec![Instruction::Nop], Terminator::Jump(0))
                .with_loop_bound(4),
        );
        let cfg = cfg::build(&function).unwrap();
        assert_eq!(
            static_bound(&function, &cfg, Some(vec![3])).unwrap(),
            Some(12)
        );

        let clock = MachineClockHint::new(100_000_000)
            .with_cycles(InstructionClass::Constant, 2);
        assert_eq!(clock.cycles(InstructionClass::Constant), Some(2));
    }
}
