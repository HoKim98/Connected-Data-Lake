// SPDX-License-Identifier: GPL-2.0-or-later
//! Combinational signal circuits with explicit input and gate wiring.

use crate::{CIRCUIT_INPUT_WIRES, Gate, Heap, Options, Outcome, Rule, signal};
use alloc::{string::String, vec::Vec};
use core::fmt::{self, Write};

/// An immutable acyclic circuit returning one word from five input words.
pub struct CircuitImage {
    gates: Vec<Gate>,
    outputs: [u32; 64],
}

fn failure(status: u32) -> Outcome {
    Outcome {
        status,
        ..Outcome::default()
    }
}

impl CircuitImage {
    pub fn new(gates: Vec<Gate>, outputs: [u32; 64]) -> Result<Self, Outcome> {
        if gates.len() > 1048576 {
            return Err(failure(4));
        }
        for (index, gate) in gates.iter().enumerate() {
            let end = CIRCUIT_INPUT_WIRES + index;
            if [gate.condition, gate.when_clear, gate.when_set]
                .iter()
                .any(|&wire| wire as usize >= end)
            {
                return Err(Outcome {
                    status: 4,
                    instruction: index as u32,
                    ..Outcome::default()
                });
            }
        }
        let end = CIRCUIT_INPUT_WIRES + gates.len();
        if outputs.iter().any(|&wire| wire as usize >= end) {
            return Err(failure(4));
        }
        Ok(Self { gates, outputs })
    }

    pub fn gates(&self) -> &[Gate] {
        &self.gates
    }

    pub fn outputs(&self) -> &[u32; 64] {
        &self.outputs
    }

    fn capture(circuit: signal::Circuit<'_>) -> Option<Self> {
        let mut live = Vec::new();
        live.try_reserve_exact(circuit.node_count()).ok()?;
        live.resize(circuit.node_count(), false);
        for &node in circuit.outputs() {
            live[node as usize] = true;
        }
        for node in (2..live.len()).rev() {
            if live[node] {
                let (_, low, high) = circuit.gate(node)?;
                live[low as usize] = true;
                live[high as usize] = true;
            }
        }
        let mut remapped = Vec::new();
        remapped.try_reserve_exact(live.len()).ok()?;
        remapped.resize(live.len(), 0u32);
        remapped[1] = 1;
        let mut gates = Vec::new();
        gates
            .try_reserve_exact(live[2..].iter().filter(|&&x| x).count())
            .ok()?;
        for (node, &used) in live.iter().enumerate().skip(2) {
            if used {
                let (variable, low, high) = circuit.gate(node)?;
                let condition = 2 + (variable % 5) * 64 + variable / 5;
                let when_clear = remapped[low as usize];
                let when_set = remapped[high as usize];
                if when_clear == 0 && when_set == 1 {
                    remapped[node] = condition;
                } else {
                    remapped[node] = (CIRCUIT_INPUT_WIRES + gates.len()) as u32;
                    gates.push(Gate {
                        condition,
                        when_clear,
                        when_set,
                    });
                }
            }
        }
        let mut outputs = [0; 64];
        for (output, &node) in outputs.iter_mut().zip(circuit.outputs()) {
            *output = remapped[node as usize];
        }
        Self::new(gates, outputs).ok()
    }

    pub fn from_bpf(
        image: &[u8],
        rules: &[Rule],
        options: Options,
    ) -> Result<Self, Outcome> {
        let mut circuit = None;
        let outcome = signal::synthesize_with(
            image,
            rules,
            options,
            &Heap,
            &mut |graph| {
                circuit = Self::capture(graph);
                circuit.is_some()
            },
        );
        if outcome.status != 0 {
            return Err(outcome);
        }
        let circuit = circuit.ok_or_else(|| failure(3))?;
        let outcome = circuit.equivalent(image, rules, options);
        if outcome.status != 0 {
            return Err(outcome);
        }
        Ok(circuit)
    }

    pub fn admit(&self, rules: &[Rule], options: Options) -> Outcome {
        signal::admit_circuit_with(
            &self.gates,
            &self.outputs,
            rules,
            options,
            &Heap,
        )
    }

    pub fn equivalent(
        &self,
        image: &[u8],
        rules: &[Rule],
        options: Options,
    ) -> Outcome {
        signal::equivalent_circuit_with(
            image,
            &self.gates,
            &self.outputs,
            rules,
            options,
            &Heap,
        )
    }

    pub fn evaluate(&self, arguments: [u64; 5]) -> Result<u64, Outcome> {
        let mut wires = Vec::new();
        let count = CIRCUIT_INPUT_WIRES + self.gates.len();
        wires.try_reserve_exact(count).map_err(|_| failure(3))?;
        wires.resize(count, 0u8);
        wires[1] = 1;
        for (argument, value) in arguments.iter().enumerate() {
            for bit in 0..64 {
                wires[2 + argument * 64 + bit] = ((value >> bit) & 1) as u8;
            }
        }
        for (index, gate) in self.gates.iter().enumerate() {
            let source = if wires[gate.condition as usize] == 0 {
                gate.when_clear
            } else {
                gate.when_set
            };
            wires[CIRCUIT_INPUT_WIRES + index] = wires[source as usize];
        }
        Ok(self
            .outputs
            .iter()
            .enumerate()
            .fold(0, |value, (bit, &wire)| {
                value | (u64::from(wires[wire as usize]) << bit)
            }))
    }

    /// Emits the checked gates behind a synchronous capture/complete interface.
    pub fn verilog(&self) -> Result<Vec<u8>, Outcome> {
        struct Wire(u32);
        impl fmt::Display for Wire {
            fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.0 {
                    0 | 1 => write!(output, "1'b{}", self.0),
                    wire if wire < CIRCUIT_INPUT_WIRES as u32 => {
                        write!(output, "captured[{}]", wire - 2)
                    }
                    wire => write!(output, "n{wire}"),
                }
            }
        }
        let capacity = self
            .gates
            .len()
            .checked_mul(192)
            .and_then(|value| value.checked_add(4096))
            .ok_or_else(|| failure(3))?;
        let mut design = String::new();
        design.try_reserve_exact(capacity).map_err(|_| failure(3))?;
        design.push_str(
            "module polytime_top(\n\
             input wire clk, rst, start,\n\
             input wire [31:0] record,\n\
             input wire [2047:0] arguments,\n\
             output reg done, trapped,\n\
             output reg [63:0] status,\n\
             output wire mem_read, mem_write, host_request,\n\
             input wire [63:0] mem_rdata, host_answer,\n\
             input wire host_ready);\n\
             reg [319:0] captured;\n\
             assign mem_read = 1'b0;\n\
             assign mem_write = 1'b0;\n\
             assign host_request = 1'b0;\n",
        );
        for (index, gate) in self.gates.iter().enumerate() {
            let wire = CIRCUIT_INPUT_WIRES + index;
            writeln!(
                design,
                "wire n{wire} = {} ? {} : {};",
                Wire(gate.condition),
                Wire(gate.when_set),
                Wire(gate.when_clear)
            )
            .map_err(|_| failure(3))?;
        }
        design.push_str("wire [63:0] transition = {");
        for (index, &wire) in self.outputs.iter().rev().enumerate() {
            if index != 0 {
                design.push(',');
            }
            write!(design, "{}", Wire(wire)).map_err(|_| failure(3))?;
        }
        design.push_str(
            "};\n\
             always @(posedge clk) begin\n\
             if (rst) begin\n\
             captured <= arguments[319:0];\n\
             done <= 1'b0;\n\
             trapped <= (record != 32'd0);\n\
             status <= 64'b0;\n\
             end else if (start && !done) begin\n\
             status <= transition;\n\
             done <= 1'b1;\n\
             end\n\
             end\n\
             endmodule\n",
        );
        Ok(design.into_bytes())
    }
}
