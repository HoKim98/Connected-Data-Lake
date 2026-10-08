//! Every constant this crate defines.

/// The measurement name of cached grouped-query attention.
pub const ATTENTION: &str = "cached-attention";
/// The integer argument an RTL simulation hands its record.
pub const DEFAULT_ARGUMENT: u64 = 0;
/// The CUDA binary `ptxas` writes.
pub const DEFAULT_CUBIN: &str = "target/tensor-guest/tensor.cubin";
/// The CUDA device ordinal a launch enters.
pub const DEFAULT_DEVICE: u32 = 0;
/// The linear memory a GPU launch maps.
pub const DEFAULT_GPU_MEMORY: &str = "target/tensor-guest/tensor-gpu.memory";
/// The PolyASM image the guest build writes.
pub const DEFAULT_GUEST: &str =
    "target/tensor-guest/wasm_direct_example_tensor_guest.poly";
/// The Cargo target directory of the guest build.
pub const DEFAULT_GUEST_BUILD: &str = "target/tensor-guest/build";
/// The directory receiving the guest image.
pub const DEFAULT_GUEST_DIRECTORY: &str = "target/tensor-guest";
/// The Qwen3 decoder layer the layer command runs.
pub const DEFAULT_LAYER: usize = 0;
/// The model directory the `just _ai-inference-model` recipe fills.
pub const DEFAULT_MODEL_DIRECTORY: &str = "./data/ai-inference/Qwen3-0.6B";
/// The file receiving a command's result.
pub const DEFAULT_OUTPUT: &str = "/dev/stdout";
/// The PTX the GPU machine writes.
pub const DEFAULT_PTX: &str = "target/tensor-guest/tensor.ptx";
/// The Verilog bench the RTL command writes.
pub const DEFAULT_RTL_BENCH: &str = "target/tensor-guest/bench.v";
/// The hexadecimal memory image the RTL bench loads.
pub const DEFAULT_RTL_HEX: &str = "target/tensor-guest/memory.hex";
/// The toolchain providing the PolyASM targets.
pub const DEFAULT_TOOLCHAIN: &str = "polyasm-stage1-llvm";
/// The work summing the five portable transcendentals.
pub const ELEMENTARY_WORK: &str = "tensor-elementary";
/// What the GPU machine appends to its module prefix to name the entry.
pub const GPU_ENTRY_SUFFIX: &str = "_entry";
/// The PTX bytes the GPU machine writes at most.
pub const GPU_OBJECT_BYTES: usize = 16 << 20;
/// The records one GPU image holds at most.
pub const GPU_RECORDS: usize = 1024;
/// The guest registers of the GPU machine.
pub const GPU_REGISTERS: usize = 32;
/// The alignment of the GPU stack top.
pub const GPU_STACK_ALIGNMENT: u64 = 16;
/// The file name of the guest image.
pub const GUEST_IMAGE: &str = "wasm_direct_example_tensor_guest.poly";
/// The Cargo package of the guest library.
pub const GUEST_PACKAGE: &str = "wasm-direct-example-tensor-guest";
/// The measurement name of the imported SwiGLU classifier.
pub const IMPORT: &str = "imported-swiglu";
/// The kernel works in their measurement order: matrix product, fused
/// arithmetic, dot product, cube and permuted hypercube reductions.
pub const KERNEL_WORKS: [&str; 5] = [
    "tensor-matmul",
    "tensor-fused",
    "tensor-dot",
    "tensor-cube",
    "tensor-hypercube",
];
/// The native kernel measurements in their order.
pub const KERNELS: [&str; 5] = [
    "fused",
    "dot",
    "matmul",
    "cube-reduce",
    "hypercube-permute-reduce",
];
/// The period of the generated Qwen3 layer input.
pub const LAYER_INPUT_PERIOD: usize = 16;
/// The file extension of an ONNX checkpoint.
pub const ONNX_EXTENSION: &str = "onnx";
/// The work projecting one input through a checkpoint matrix.
pub const PROJECT_WORK: &str = "tensor-project";
/// What every PTX architecture name starts with.
pub const PTX_TARGET_PREFIX: &str = "sm_";
/// The Icarus Verilog bench around one `polytime_top` circuit.
///
/// The bench serves the circuit's memory port from the loaded image, runs
/// one record until it finishes or the cycle budget ends, and prints the
/// record's status, trap state and cycle count.
pub const RTL_BENCH: &str = r#"`timescale 1ns/1ps
module bench;
reg clk = 0, rst = 1, start = 0;
wire done, trapped, mem_lock, mem_read, mem_write, host_request;
wire [7:0] trap_kind, mem_strobe, host_ordinal;
wire [63:0] status, mem_wdata;
wire [31:0] mem_address;
reg [63:0] mem_rdata = 0;
reg [7:0] memory [0:{last}];
integer i, cycles = 0;
polytime_top dut (
 .clk(clk), .rst(rst), .start(start), .record(32'd{record}), .arguments(2048'd{argument}),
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
 if (host_request) begin
  $display("record={record} host_request=%0d cycles=%0d", host_ordinal, cycles);
  $finish;
 end
 if (mem_write)
  for (integer write_byte = 0; write_byte < 8; write_byte = write_byte + 1)
   if (mem_strobe[write_byte] && mem_address + write_byte < {length})
    memory[mem_address + write_byte] <= mem_wdata[write_byte*8 +: 8];
end
initial begin
 for (i = 0; i < {length}; i = i + 1) memory[i] = 0;
 $readmemh("{hex}", memory, 0, {populated_last});
 repeat (2) @(posedge clk);
 @(negedge clk); rst = 0; start = 1;
 while (done !== 1 && cycles < {cycles}) @(posedge clk);
 @(negedge clk);
 $display("record={record} argument={argument} done=%0d trapped=%0d trap_kind=%0d status=%0d cycles=%0d", done, trapped, trap_kind, status, cycles);
 $finish;
end
endmodule
"#;
/// The file extension of a Safetensors checkpoint.
pub const SAFETENSORS_EXTENSION: &str = "safetensors";
/// The measurement name of the generated SwiGLU classifier.
pub const SWIGLU: &str = "swiglu";
/// The down projection of an imported SwiGLU checkpoint.
pub const SWIGLU_DOWN: &str = "down.weight";
/// The gate projection of an imported SwiGLU checkpoint.
pub const SWIGLU_GATE: &str = "gate.weight";
/// The classification head of an imported SwiGLU checkpoint.
pub const SWIGLU_HEAD: &str = "head.weight";
/// The projections of one SwiGLU layer: gate, up and down.
pub const SWIGLU_PROJECTIONS: usize = 3;
/// The up projection of an imported SwiGLU checkpoint.
pub const SWIGLU_UP: &str = "up.weight";
/// The namespace `#[export]` publishes every work under.
pub const WORK_NAMESPACE: &str = "env";
