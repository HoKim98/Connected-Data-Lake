// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{
    CIRCUIT_INPUT_WIRES, CircuitImage, Condition, Gate, MAX_CIRCUIT_GATES,
    Options, Outcome, Projection, Rule, SigBpfImage,
};
use alloc::vec::Vec;

fn failure(status: u32) -> Outcome {
    Outcome {
        status,
        ..Outcome::default()
    }
}

fn closure(mask: u64, value: u64) -> Result<Rule, Outcome> {
    if value & !mask != 0 {
        return Err(failure(4));
    }
    let mut rule = Rule {
        expected: value,
        condition_count: 1,
        projection_count: 1,
        ..Rule::default()
    };
    rule.conditions[0] = Condition {
        argument: 0,
        mask,
        value,
        reserved: 0,
    };
    rule.projections[0] = Projection {
        value: 5,
        mask,
        shift: 0,
    };
    Ok(rule)
}

fn specialize(
    source: &CircuitImage,
    mask: u64,
    value: u64,
) -> Result<CircuitImage, Outcome> {
    let count = CIRCUIT_INPUT_WIRES + source.gates().len();
    let mut names = Vec::new();
    names.try_reserve_exact(count).map_err(|_| failure(3))?;
    names.extend(0..CIRCUIT_INPUT_WIRES as u32);
    for bit in 0..64 {
        if mask >> bit & 1 != 0 {
            names[2 + bit] = (value >> bit & 1) as u32;
        }
    }
    let mut gates = Vec::new();
    gates
        .try_reserve_exact(source.gates().len())
        .map_err(|_| failure(3))?;
    for gate in source.gates() {
        let gate = Gate {
            condition: names[gate.condition as usize],
            when_clear: names[gate.when_clear as usize],
            when_set: names[gate.when_set as usize],
        };
        let name = if gate.condition == 0 || gate.when_clear == gate.when_set {
            gate.when_clear
        } else if gate.condition == 1 {
            gate.when_set
        } else if gate.when_clear == 0 && gate.when_set == 1 {
            gate.condition
        } else {
            let name = (CIRCUIT_INPUT_WIRES + gates.len()) as u32;
            gates.push(gate);
            name
        };
        names.push(name);
    }
    let outputs = source.outputs().map(|wire| names[wire as usize]);
    let mut live = Vec::new();
    live.try_reserve_exact(CIRCUIT_INPUT_WIRES + gates.len())
        .map_err(|_| failure(3))?;
    live.resize(CIRCUIT_INPUT_WIRES + gates.len(), false);
    for wire in outputs {
        live[wire as usize] = true;
    }
    for (index, gate) in gates.iter().enumerate().rev() {
        if live[CIRCUIT_INPUT_WIRES + index] {
            for wire in [gate.condition, gate.when_clear, gate.when_set] {
                live[wire as usize] = true;
            }
        }
    }
    names.clear();
    names.extend(0..CIRCUIT_INPUT_WIRES as u32);
    let mut retained = Vec::new();
    retained
        .try_reserve_exact(gates.len())
        .map_err(|_| failure(3))?;
    for (index, gate) in gates.iter().enumerate() {
        if live[CIRCUIT_INPUT_WIRES + index] {
            names.push((CIRCUIT_INPUT_WIRES + retained.len()) as u32);
            retained.push(Gate {
                condition: names[gate.condition as usize],
                when_clear: names[gate.when_clear as usize],
                when_set: names[gate.when_set as usize],
            });
        } else {
            names.push(0);
        }
    }
    CircuitImage::new(retained, outputs.map(|wire| names[wire as usize]))
}

fn guarded(
    source: &CircuitImage,
    candidate: &CircuitImage,
    mask: u64,
    value: u64,
) -> Result<CircuitImage, Outcome> {
    let count = source
        .gates()
        .len()
        .checked_add(candidate.gates().len())
        .and_then(|count| count.checked_add(mask.count_ones() as usize + 64))
        .filter(|&count| count <= MAX_CIRCUIT_GATES)
        .ok_or_else(|| failure(3))?;
    let mut gates = Vec::new();
    gates.try_reserve_exact(count).map_err(|_| failure(3))?;
    gates.extend_from_slice(source.gates());
    let remap = |wire: u32| {
        if wire as usize >= CIRCUIT_INPUT_WIRES {
            wire + source.gates().len() as u32
        } else {
            wire
        }
    };
    for gate in candidate.gates() {
        gates.push(Gate {
            condition: remap(gate.condition),
            when_clear: remap(gate.when_clear),
            when_set: remap(gate.when_set),
        });
    }
    let mut inside = 1;
    for bit in 0..64 {
        if mask >> bit & 1 != 0 {
            let gate = if value >> bit & 1 == 0 {
                Gate {
                    condition: 2 + bit,
                    when_clear: inside,
                    when_set: 0,
                }
            } else {
                Gate {
                    condition: 2 + bit,
                    when_clear: 0,
                    when_set: inside,
                }
            };
            inside = (CIRCUIT_INPUT_WIRES + gates.len()) as u32;
            gates.push(gate);
        }
    }
    let mut outputs = [0; 64];
    for (bit, output) in outputs.iter_mut().enumerate() {
        *output = (CIRCUIT_INPUT_WIRES + gates.len()) as u32;
        gates.push(Gate {
            condition: inside,
            when_clear: source.outputs()[bit],
            when_set: remap(candidate.outputs()[bit]),
        });
    }
    CircuitImage::new(gates, outputs)
}

pub struct ClosedStateImage {
    circuit: CircuitImage,
    mask: u64,
    value: u64,
    admission: [Outcome; 2],
}

impl ClosedStateImage {
    pub fn new(
        source: &SigBpfImage,
        mask: u64,
        value: u64,
        options: Options,
    ) -> Result<Self, Outcome> {
        let rule = closure(mask, value)?;
        let admitted = crate::admit(source.bytes(), &[rule], options);
        if admitted.status != 0 {
            return Err(admitted);
        }
        let original = source.circuit(options)?;
        let candidate = specialize(&original, mask, value)?;
        Self::finish(
            source, &original, candidate, mask, value, admitted, options,
        )
    }

    pub fn from_candidate(
        source: &SigBpfImage,
        candidate: CircuitImage,
        mask: u64,
        value: u64,
        options: Options,
    ) -> Result<Self, Outcome> {
        let rule = closure(mask, value)?;
        let admitted = crate::admit(source.bytes(), &[rule], options);
        if admitted.status != 0 {
            return Err(admitted);
        }
        let original = source.circuit(options)?;
        Self::finish(
            source, &original, candidate, mask, value, admitted, options,
        )
    }

    fn finish(
        source: &SigBpfImage,
        original: &CircuitImage,
        candidate: CircuitImage,
        mask: u64,
        value: u64,
        admitted: Outcome,
        options: Options,
    ) -> Result<Self, Outcome> {
        let joined = guarded(original, &candidate, mask, value)?;
        let equivalent =
            joined.equivalent(source.bytes(), source.rules(), options);
        if equivalent.status != 0 {
            return Err(equivalent);
        }
        Ok(Self {
            circuit: candidate,
            mask,
            value,
            admission: [admitted, equivalent],
        })
    }

    pub fn circuit(&self) -> &CircuitImage {
        &self.circuit
    }

    pub fn admission(&self) -> [Outcome; 2] {
        self.admission
    }

    pub fn enter(&self, state: u64) -> Result<ClosedState<'_>, Outcome> {
        if state & self.mask != self.value {
            return Err(Outcome {
                arguments: [state, 0, 0, 0, 0],
                ..failure(4)
            });
        }
        Ok(ClosedState { image: self, state })
    }
}

pub struct ClosedState<'a> {
    image: &'a ClosedStateImage,
    state: u64,
}

impl ClosedState<'_> {
    pub fn state(&self) -> u64 {
        self.state
    }

    pub fn step(&mut self, signals: [u64; 4]) -> Result<u64, Outcome> {
        let next = self.image.circuit.evaluate([
            self.state, signals[0], signals[1], signals[2], signals[3],
        ])?;
        self.state = next;
        Ok(next)
    }
}
