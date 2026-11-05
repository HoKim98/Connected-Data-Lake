// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{CIRCUIT_INPUT_WIRES, Gate};

pub(crate) fn reduce(
    source: &[Gate],
    outputs: [u32; 64],
    mask: u64,
    value: u64,
    names: &mut [u32],
    live: &mut [u8],
    gates: &mut [Gate],
) -> Option<(usize, [u32; 64])> {
    let count = CIRCUIT_INPUT_WIRES.checked_add(source.len())?;
    let names = names.get_mut(..count)?;
    let live = live.get_mut(..count)?;
    let gates = gates.get_mut(..source.len())?;
    for (index, name) in names[..CIRCUIT_INPUT_WIRES].iter_mut().enumerate() {
        *name = index as u32;
    }
    for bit in 0..64 {
        if mask >> bit & 1 != 0 {
            names[2 + bit] = (value >> bit & 1) as u32;
        }
    }
    let mut used = 0usize;
    for (index, gate) in source.iter().enumerate() {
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
            let name = (CIRCUIT_INPUT_WIRES + used) as u32;
            gates[used] = gate;
            used += 1;
            name
        };
        names[CIRCUIT_INPUT_WIRES + index] = name;
    }
    let outputs = outputs.map(|wire| names[wire as usize]);
    live.fill(0);
    for wire in outputs {
        live[wire as usize] = 1;
    }
    for (index, gate) in gates[..used].iter().enumerate().rev() {
        if live[CIRCUIT_INPUT_WIRES + index] != 0 {
            for wire in [gate.condition, gate.when_clear, gate.when_set] {
                live[wire as usize] = 1;
            }
        }
    }
    for (index, name) in names[..CIRCUIT_INPUT_WIRES].iter_mut().enumerate() {
        *name = index as u32;
    }
    let mut retained = 0usize;
    for index in 0..used {
        if live[CIRCUIT_INPUT_WIRES + index] != 0 {
            let gate = gates[index];
            names[CIRCUIT_INPUT_WIRES + index] =
                (CIRCUIT_INPUT_WIRES + retained) as u32;
            gates[retained] = Gate {
                condition: names[gate.condition as usize],
                when_clear: names[gate.when_clear as usize],
                when_set: names[gate.when_set as usize],
            };
            retained += 1;
        } else {
            names[CIRCUIT_INPUT_WIRES + index] = 0;
        }
    }
    Some((retained, outputs.map(|wire| names[wire as usize])))
}
