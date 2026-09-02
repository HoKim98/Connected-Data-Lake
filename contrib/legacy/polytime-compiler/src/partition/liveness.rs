use alloc::{vec, vec::Vec};

use crate::{
    capability::CapabilityReport,
    error::Result,
    graph::{BlockId, Function, Register},
};
use ::wasm_direct_core::primitive::{ShortPrimitive};

pub(super) struct Liveness {
    defined: Vec<Vec<bool>>,
    live_in: Vec<Vec<bool>>,
    live_out: Vec<Vec<bool>>,
    terminator_inputs: Vec<Vec<bool>>,
}

impl Liveness {
    pub(super) fn analyze(
        function: &Function,
        report: &CapabilityReport,
    ) -> Result<Self> {
        let blocks = function.blocks.len();
        let registers = function.registers.len();
        let mut defined = vec![vec![false; registers]; blocks];
        let mut used = vec![vec![false; registers]; blocks];
        let mut terminator_inputs = vec![vec![false; registers]; blocks];
        for (block, source) in function.blocks.iter().enumerate() {
            for instruction in &source.instructions {
                instruction.visit_inputs(|register| {
                    let register = register.to_usize();
                    if !defined[block][register] {
                        used[block][register] = true;
                    }
                });
                instruction.visit_outputs(|register| {
                    defined[block][register.to_usize()] = true;
                });
            }
            source.terminator.visit_inputs(|register| {
                let register = register.to_usize();
                terminator_inputs[block][register] = true;
                if !defined[block][register] {
                    used[block][register] = true;
                }
            });
        }

        let mut live_in = used.clone();
        let mut live_out = vec![vec![false; registers]; blocks];
        loop {
            let mut changed = false;
            for block in (0..blocks).rev() {
                if !report.cfg().is_reachable(block as BlockId) {
                    continue;
                }
                let mut output = vec![false; registers];
                for &successor in report.cfg().successors(block as BlockId) {
                    union(&mut output, &live_in[successor.to_usize()]);
                }
                let mut input = used[block].clone();
                for register in 0..registers {
                    input[register] |=
                        output[register] && !defined[block][register];
                }
                changed |= output != live_out[block] || input != live_in[block];
                live_out[block] = output;
                live_in[block] = input;
            }
            if !changed {
                break;
            }
        }
        Ok(Self {
            defined,
            live_in,
            live_out,
            terminator_inputs,
        })
    }

    #[inline]
    pub(super) fn inputs(&self, block: BlockId) -> &[bool] {
        &self.live_in[block.to_usize()]
    }

    pub(super) fn outputs(&self, block: BlockId) -> Vec<bool> {
        let block = block.to_usize();
        self.defined[block]
            .iter()
            .zip(&self.live_out[block])
            .zip(&self.terminator_inputs[block])
            .map(|((&defined, &live), &terminator)| {
                defined && (live || terminator)
            })
            .collect()
    }
}

fn union(output: &mut [bool], input: &[bool]) {
    for (output, &input) in output.iter_mut().zip(input) {
        *output |= input;
    }
}

pub(super) fn registers(bits: impl AsRef<[bool]>) -> Vec<Register> {
    bits.as_ref()
        .iter()
        .enumerate()
        .filter_map(|(register, &present)| {
            present.then_some(register as Register)
        })
        .collect()
}
