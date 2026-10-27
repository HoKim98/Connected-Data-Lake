// SPDX-License-Identifier: GPL-2.0-or-later

use crate::{CIRCUIT_INPUT_WIRES, CircuitImage, Outcome};
use alloc::{string::String, vec::Vec};
use core::fmt::{self, Write};

struct Wire {
    member: usize,
    index: u32,
}

impl fmt::Display for Wire {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.index {
            0 | 1 => write!(output, "1'b{}", self.index),
            index if index < CIRCUIT_INPUT_WIRES as u32 => {
                write!(output, "sq_arguments[{}]", index - 2)
            }
            index => write!(output, "m{}_n{index}", self.member),
        }
    }
}

fn failure(status: u32) -> Outcome {
    Outcome {
        status,
        ..Outcome::default()
    }
}

impl CircuitImage {
    /// Emit a shared SQ/CQ interface for ordered, independent instruments.
    /// Each accepted SQ entry produces one CQ entry with its original tag
    /// and member results in consecutive low-to-high 64-bit lanes. CQ
    /// backpressure retains the complete entry. Consumption and admission
    /// share a clock edge, allowing one entry per cycle after reset.
    pub fn queue_verilog(members: &[&Self]) -> Result<Vec<u8>, Outcome> {
        if members.is_empty() {
            return Err(failure(4));
        }
        let width = members.len().checked_mul(64).ok_or_else(|| failure(3))?;
        let capacity = members.iter().try_fold(2048usize, |size, member| {
            member
                .gates()
                .len()
                .checked_mul(256)
                .and_then(|bytes| bytes.checked_add(8192))
                .and_then(|bytes| size.checked_add(bytes))
        });
        let mut design = String::new();
        design
            .try_reserve_exact(capacity.ok_or_else(|| failure(3))?)
            .map_err(|_| failure(3))?;
        writeln!(
            design,
            "module polytime_queue(\n\
             input wire clk, rst, sq_valid, cq_ready,\n\
             input wire [63:0] sq_tag,\n\
             input wire [319:0] sq_arguments,\n\
             output wire sq_ready,\n\
             output reg cq_valid,\n\
             output reg [63:0] cq_tag,\n\
             output reg [{}:0] cq_results);\n\
             assign sq_ready = !rst && (!cq_valid || cq_ready);",
            width - 1,
        )
        .map_err(|_| failure(3))?;
        for (member, circuit) in members.iter().enumerate() {
            for (gate, value) in circuit.gates().iter().enumerate() {
                let wire = |index| Wire { member, index };
                writeln!(
                    design,
                    "wire m{member}_n{} = {} ? {} : {};",
                    CIRCUIT_INPUT_WIRES + gate,
                    wire(value.condition),
                    wire(value.when_set),
                    wire(value.when_clear),
                )
                .map_err(|_| failure(3))?;
            }
            write!(design, "wire [63:0] result_{member} = {{")
                .map_err(|_| failure(3))?;
            for (position, &index) in circuit.outputs().iter().rev().enumerate()
            {
                if position != 0 {
                    design.push(',');
                }
                write!(design, "{}", Wire { member, index })
                    .map_err(|_| failure(3))?;
            }
            design.push_str("};\n");
        }
        design.push_str(
            "always @(posedge clk) begin\n\
             if (rst) begin\n\
             cq_valid <= 1'b0;\n\
             cq_tag <= 64'b0;\n\
             cq_results <= 0;\n\
             end else if (sq_ready) begin\n\
             cq_valid <= sq_valid;\n\
             if (sq_valid) begin\n\
             cq_tag <= sq_tag;\n\
             cq_results <= {",
        );
        for (position, member) in (0..members.len()).rev().enumerate() {
            if position != 0 {
                design.push(',');
            }
            write!(design, "result_{member}").map_err(|_| failure(3))?;
        }
        design.push_str("};\nend\nend\nend\nendmodule\n");
        Ok(design.into_bytes())
    }
}
