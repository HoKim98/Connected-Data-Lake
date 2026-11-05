//! Extend a proven loop-phi seat through a single-consumer sum chain.

use super::*;

impl Lowering<'_, '_> {
    /// The final update already shares its phi's permanent seat. Earlier
    /// additions take that seat too when each old sum is read exactly
    /// once, as the next addition's left operand in the same loop block.
    /// Every pinned seat stays out of the free list and every operand keeps its
    /// order.
    pub(super) fn pin_float_chains(&mut self, sharing: &HashMap<usize, usize>) {
        if sharing.is_empty() {
            return;
        }
        let mut instructions = HashMap::new();
        let mut order = 0_usize;
        for (block, body) in self.layout.iter().enumerate() {
            for instruction in body.get_instructions() {
                instructions.insert(
                    key_value(instruction),
                    (block, order, instruction),
                );
                order += 1;
            }
        }
        let mut planned = Vec::new();
        for (&last, &phi) in sharing {
            let Some(&register) = self.pinned.get(&phi) else {
                continue;
            };
            if self.pinned.get(&last) != Some(&register) {
                continue;
            }
            let Some(&(block, _, last_instruction)) = instructions.get(&last)
            else {
                continue;
            };
            let Some(&(entered, _, phi_instruction)) = instructions.get(&phi)
            else {
                continue;
            };
            if block != entered
                || phi_instruction.get_opcode() != InstructionOpcode::Phi
            {
                continue;
            }
            let class = self.classes.get(&phi).copied();
            if !matches!(class, Some((32 | 64, Bank::Float)))
                || class != self.classes.get(&last).copied()
            {
                continue;
            }

            let mut chain = Vec::new();
            let mut visited = HashSet::new();
            let mut current = last;
            let mut accepted = false;
            while visited.insert(current) {
                let Some(&(defined, position, instruction)) =
                    instructions.get(&current)
                else {
                    break;
                };
                if defined != block
                    || instruction.get_opcode() != InstructionOpcode::FAdd
                    || instruction.get_type() != last_instruction.get_type()
                {
                    break;
                }
                let Some(left) = instruction
                    .basic_operand(0)
                    .and_then(|operand| operand.value())
                else {
                    break;
                };
                let Some(right) = instruction
                    .basic_operand(1)
                    .and_then(|operand| operand.value())
                else {
                    break;
                };
                let left = key_basic(self.resolved(left));
                let right = key_basic(self.resolved(right));
                // A right operand stays intact while walking the chain.
                // Multi-use earlier sums are rejected below too.
                if right == left
                    || right == phi
                    || self.pinned.get(&right) == Some(&register)
                {
                    break;
                }
                chain.push((current, position));
                if left == phi {
                    accepted = true;
                    break;
                }
                if self.pinned.contains_key(&left)
                    || self.spilled.contains_key(&left)
                    || self.shapes.contains_key(&left)
                    || self.edged.contains(&left)
                    || self.replayed.contains(&left)
                    || self.held_through.contains(&left)
                    || self.deferred.contains(&left)
                    || self.deferring.contains(&left)
                    || self.escaping.contains(&left)
                    || self
                        .compared_uses
                        .get(&left)
                        .copied()
                        .unwrap_or_default()
                        != 0
                {
                    break;
                }
                if self.read_in.get(&left).map(Vec::as_slice)
                    != Some(&[(block, position)])
                {
                    break;
                }
                current = left;
            }
            if !accepted || chain.len() < 2 {
                continue;
            }
            let first = chain.last().unwrap().1;
            let final_position = chain[0].1;
            // Existing phi sharing proves safety only at the final update.
            // Earlier writes additionally require every old-phi read to be
            // at or before the first addition, including delayed edge uses.
            let Some(reads) = self.read_in.get(&phi) else {
                continue;
            };
            if reads
                .iter()
                .any(|&(at_block, at)| at_block != block || at > first)
                || reads
                    .iter()
                    .filter(|&&(at_block, at)| at_block == block && at == first)
                    .count()
                    != 1
            {
                continue;
            }
            if instructions.values().any(|&(at_block, at, instruction)| {
                at_block == block
                    && first <= at
                    && at <= final_position
                    && matches!(
                        instruction.get_opcode(),
                        InstructionOpcode::Call
                            | InstructionOpcode::Invoke
                            | InstructionOpcode::CallBr
                    )
            }) {
                continue;
            }
            // Skip the already-shared final update. Intermediate additions
            // become aliases of an existing permanent seat rather than new
            // seats.
            planned.extend(
                chain.into_iter().skip(1).map(|(key, _)| (key, register)),
            );
        }
        for (key, register) in planned {
            self.pinned.insert(key, register);
            self.edged.insert(key);
        }
    }
}
