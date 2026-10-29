// SPDX-License-Identifier: GPL-2.0-or-later
use super::*;

impl<M: Memory + ?Sized> Engine<'_, M> {
    pub(super) fn assignment(&mut self, mut bad: u32, output: &Word) {
        let mut values = [0u8; VARIABLES];
        while bad > 1 {
            let node = self.nodes[wide(bad)];
            values[wide(node.variable)] = u8::from(node.low == 0);
            bad = if node.low == 0 { node.high } else { node.low };
        }
        for i in 0..64 {
            let mut bit = output.bits[i];
            for a in 0..5 {
                self.result.arguments[a] |= u64::from(values[i * 5 + a]) << i;
            }
            while bit > 1 {
                let node = self.nodes[wide(bit)];
                bit = if values[wide(node.variable)] == 0 {
                    node.low
                } else {
                    node.high
                };
            }
            self.result.output |= u64::from(bit) << i;
        }
    }

    pub(crate) fn finish_word(
        &mut self,
        output: &Word,
        path: u32,
        rules: &[Rule],
    ) {
        if output.kind != SCALAR {
            self.fail(2);
            return;
        }
        for (index, rule) in rules.iter().enumerate() {
            let mut condition = path;
            let mut different = 0;
            for c in &rule.conditions[..wide(rule.condition_count)] {
                for i in 0..64 {
                    if (c.mask >> i) & 1 != 0 {
                        let bit = if c.argument == 5 {
                            output.bits[i]
                        } else {
                            self.arguments[wide(c.argument)].bits[i]
                        };
                        let selected = if (c.value >> i) & 1 == 0 {
                            self.invert(bit)
                        } else {
                            bit
                        };
                        condition = self.apply(AND, condition, selected);
                    }
                }
            }
            for i in 0..64 {
                let mut bit = u32::from((rule.expected >> i) & 1 != 0);
                for p in &rule.projections[..wide(rule.projection_count)] {
                    let source = i + wide(p.shift);
                    if source < 64 && (p.mask >> i) & 1 != 0 {
                        let projected = if p.value == 5 {
                            output.bits[source]
                        } else {
                            self.arguments[wide(p.value)].bits[source]
                        };
                        bit = self.apply(XOR, bit, projected);
                    }
                }
                different = self.apply(OR, different, bit);
            }
            different = self.apply(AND, condition, different);
            if self.result.status != 0 {
                return;
            }
            if different != 0 {
                self.result.rule = narrow(index);
                self.assignment(different, output);
                self.fail(1);
                return;
            }
        }
        let first = self.covered == 0;
        if self.output.is_some() {
            let outside = if first { 0 } else { self.invert(path) };
            for bit in 0..64 {
                let previous = self.output.as_ref().unwrap()[bit];
                if first || previous == output.bits[bit] {
                    self.output.as_mut().unwrap()[bit] = output.bits[bit];
                    continue;
                }
                // The total-coverage check closes the remaining input domain;
                // merging only replaces values selected by this return path.
                let kept = self.apply(AND, outside, previous);
                let taken = self.apply(AND, path, output.bits[bit]);
                let combined = self.apply(OR, kept, taken);
                self.output.as_mut().unwrap()[bit] = combined;
            }
        }
        self.covered = self.apply(OR, self.covered, path);
    }

    pub(crate) fn circuit(
        &mut self,
        gates: &[Gate],
        outputs: &[u32; 64],
    ) -> Option<Word> {
        let count = CIRCUIT_INPUT_WIRES.checked_add(gates.len())?;
        let mut wires = Buffer::<u32, M>::new(count, self.memory)?;
        wires[1] = 1;
        for argument in 0..5 {
            let start = 2 + argument * 64;
            wires[start..start + 64]
                .copy_from_slice(&self.arguments[argument].bits);
        }
        for (index, gate) in gates.iter().enumerate() {
            self.result.instruction = narrow(index);
            self.result.steps += 1;
            if self.result.steps > self.options.steps {
                self.fail(3);
                return None;
            }
            if !self.spend() {
                return None;
            }
            let at = CIRCUIT_INPUT_WIRES + index;
            if [gate.condition, gate.when_clear, gate.when_set]
                .iter()
                .any(|&wire| wide(wire) >= at)
            {
                self.fail(4);
                return None;
            }
            let condition = wires[wide(gate.condition)];
            let clear = wires[wide(gate.when_clear)];
            let set = wires[wide(gate.when_set)];
            wires[at] = if condition == 0 || clear == set {
                clear
            } else if condition == 1 {
                set
            } else if {
                let node = self.nodes[wide(condition)];
                node.low == 0
                    && node.high == 1
                    && (clear < 2
                        || self.nodes[wide(clear)].variable > node.variable)
                    && (set < 2
                        || self.nodes[wide(set)].variable > node.variable)
            } {
                // A variable above both child functions already forms an
                // ordered decision node. Interning it directly preserves the
                // complete function and avoids constructing its two products.
                self.node(self.nodes[wide(condition)].variable, clear, set)
            } else {
                let other = self.invert(condition);
                let kept = self.apply(AND, other, clear);
                let taken = self.apply(AND, condition, set);
                self.apply(OR, kept, taken)
            };
            if self.result.status != 0 {
                return None;
            }
        }
        let mut output = Word::literal(0);
        for (bit, &wire) in outputs.iter().enumerate() {
            let Some(&value) = wires.get(wide(wire)) else {
                self.fail(4);
                return None;
            };
            output.bits[bit] = value;
        }
        Some(output)
    }
}
