// SPDX-License-Identifier: GPL-2.0-or-later

use crate::CIRCUIT_INPUT_WIRES;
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

pub(crate) fn begin(output: &mut impl Write, members: usize) -> fmt::Result {
    let width = members
        .checked_mul(64)
        .and_then(|width| width.checked_sub(1))
        .ok_or(fmt::Error)?;
    writeln!(
        output,
        "module polytime_queue(\n\
         input wire clk, rst, sq_valid, cq_ready,\n\
         input wire [63:0] sq_tag,\n\
         input wire [319:0] sq_arguments,\n\
         output wire sq_ready,\n\
         output reg cq_valid,\n\
         output reg [63:0] cq_tag,\n\
         output reg [{width}:0] cq_results);\n\
         assign sq_ready = !rst && (!cq_valid || cq_ready);"
    )
}

pub(crate) fn member(
    output: &mut impl Write,
    member: usize,
    gates: impl Iterator<Item = crate::types::Gate>,
    outputs: impl DoubleEndedIterator<Item = u32>,
) -> fmt::Result {
    for (gate, value) in gates.enumerate() {
        let wire = |index| Wire { member, index };
        writeln!(
            output,
            "wire m{member}_n{} = {} ? {} : {};",
            CIRCUIT_INPUT_WIRES + gate,
            wire(value.condition),
            wire(value.when_set),
            wire(value.when_clear)
        )?;
    }
    write!(output, "wire [63:0] result_{member} = {{")?;
    for (position, index) in outputs.rev().enumerate() {
        if position != 0 {
            output.write_char(',')?;
        }
        write!(output, "{}", Wire { member, index })?;
    }
    output.write_str("};\n")
}

pub(crate) fn end(output: &mut impl Write, members: usize) -> fmt::Result {
    output.write_str(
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
    )?;
    for (position, member) in (0..members).rev().enumerate() {
        if position != 0 {
            output.write_char(',')?;
        }
        write!(output, "result_{member}")?;
    }
    output.write_str("};\nend\nend\nend\nendmodule\n")
}

