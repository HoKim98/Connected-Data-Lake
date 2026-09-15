//! Validate an emitted tensor circuit with Icarus Verilog (test tooling only).

#![no_std]
extern crate alloc;
use alloc::{format, string::String};
use core::fmt::Write;
use wasm_direct_core::{
    error::{ErrorKind, bail},
    fs,
    path::{Path, PathBuf},
    result::Result,
};

use wasm_direct_core::math::consts;

pub async fn prepare(
    memory_path: &Path,
    bench: &Path,
    hex: &str,
    record: u32,
    seed: u32,
    expected: u64,
) -> Result<()> {
    use consts::{ONE, ZERO};
    if hex.chars().any(|c| c == '"' || c == '\\' || c.is_control()) {
        bail!(
            InvalidInput,
            "memory path cannot be represented in a Verilog string"
        );
    }
    let memory = fs::read(memory_path).await?;
    if memory.is_empty() {
        bail!(InvalidInput, "initial memory must not be empty");
    }
    let populated = memory
        .iter()
        .rposition(|byte| *byte != ZERO as u8)
        .map_or(ONE, |index| index + ONE);
    let mut output = String::new();
    for byte in &memory[..populated] {
        writeln!(output, "{byte:02x}").map_err(|_| ErrorKind::OutOfMemory)?;
    }
    write(&PathBuf::try_from(hex)?, output.as_bytes()).await?;
    let source = format!(
        r#"`timescale 1ns/1ps
module bench;
reg clk = 0, rst = 1, start = 0;
wire done, trapped, mem_lock, mem_read, mem_write, host_request;
wire [7:0] trap_kind, mem_strobe, host_ordinal;
wire [63:0] status, mem_wdata;
wire [31:0] mem_address;
reg [63:0] mem_rdata = 0;
reg [7:0] memory [0:{last}];
integer i, byte_index, cycles = 0;
polytime_top dut (
 .clk(clk), .rst(rst), .start(start), .record(32'd{record}), .arguments(2048'd{seed}),
 .done(done), .trapped(trapped), .trap_kind(trap_kind), .status(status),
 .mem_address(mem_address), .mem_lock(mem_lock), .mem_read(mem_read),
 .mem_write(mem_write), .mem_strobe(mem_strobe), .mem_wdata(mem_wdata),
 .mem_rdata(mem_rdata), .host_request(host_request), .host_ordinal(host_ordinal),
 .host_ready(1'b0), .host_answer(64'd0)
);
always #5 clk = ~clk;
always @(negedge clk) begin
 mem_rdata = 0;
 for (integer read_byte = 0; read_byte < 8; read_byte = read_byte + 1)
  if (mem_address + read_byte < {length})
   mem_rdata[read_byte*8 +: 8] = memory[mem_address + read_byte];
end
always @(posedge clk) begin
 if (!rst && start && !done) cycles <= cycles + 1;
 if (host_request) $fatal(1, "unexpected host request");
 if (mem_write)
  for (integer write_byte = 0; write_byte < 8; write_byte = write_byte + 1)
   if (mem_strobe[write_byte]) begin
    if (mem_address + write_byte >= {length}) $fatal(1, "memory write outside image");
    memory[mem_address + write_byte] <= mem_wdata[write_byte*8 +: 8];
   end
end
initial begin
 for (i = 0; i < {length}; i = i + 1) memory[i] = 0;
 $readmemh("{hex}", memory, 0, {populated_last});
 repeat (2) @(posedge clk);
 @(negedge clk); rst = 0; start = 1;
 while (done !== 1 && cycles < {cycle_limit}) @(posedge clk);
 @(negedge clk);
 if (done !== 1 || trapped !== 0 || status !== 64'd{expected})
  $fatal(1, "record {record}: done=%0d trap=%0d status=%0d cycles=%0d", done, trapped, status, cycles);
 $display("record={record} seed={seed} result=%0d cycles=%0d", status, cycles);
 $finish;
end
endmodule
"#,
        last = memory.len() - ONE,
        length = memory.len(),
        populated_last = populated - ONE,
        cycle_limit = consts::BENCH_RTL_CYCLES
    );
    write(bench, source.as_bytes()).await
}

async fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let file = fs::File::create(path, false).await?;
    let result = file.write_all(bytes).await;
    file.close().await?;
    result.map(|_| ())
}
