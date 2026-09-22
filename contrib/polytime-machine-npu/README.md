# NPU and TPU machine backends

`polytime-machine-npu` directly emits RNGD tensor bytecode and executes it on
Furiosa hardware. Architecture selection lives in `src/arch/`; Furiosa's
Warboy and RNGD contracts live under `src/arch/furiosa/`. Future NPU/TPU
families can add their own instruction sets, images and transports alongside
Furiosa. Only RNGD has an implemented numerical execution path.

## Implemented execution

- BF16 8×16 matrix/vector multiplication with eight FP32 outputs, including
  native TRF weight packing and separate input/weight DMA.
- A 16-input, 8-hidden, 8-output dense→ReLU→dense network, without bias.
  One firmware launch executes all three kernels; intermediate tensors stay
  in device DRAM. The runtime manages BF16 padding and weight layout.
- Shape-checked BF16 dense networks with FP32 bias, hidden BF16 conversion,
  ReLU, device-resident partial sums, task chunking and zero-weight tile omission.
- FP32 add/subtract/multiply/divide and fused multiply-add, sqrt, exp, tanh, sigmoid, erf, log, sin and
  cos and finite min/max; max-subtracted softmax and scalar graphs compose SiLU, GELU, Mish, reverse-mode gradients and SGD.
- Radix-2 complex FFT/inverse and CSR sparse matrix/vector graphs. Native and
  VM fixtures cover FFT lengths 8/16, empty sparse rows and four SGD updates.
- A direct BF16 Qwen3-0.6B decoder: all 28 layers, KV cache, rotary positions,
  stable attention, SiLU MLP and vocabulary projection. The two-token native
  result matches the independent CPU reference token choices.
- Streaming large BF16 matrices with bounded code/weight staging, and native
  FP32-to-BF16 conversion, including recorded ties-to-even fixtures.
- Eight-element integer logic, bounded shifts, saturation and min/max, plus
  wrapping i32 add, multiply and affine operations; sequential
  layers execute in one launch and abort immediately on a layer error.
- An eight-element FP32→BF16 ReLU kernel and a 32-byte fetch/commit copy.
- `polyasm`-enabled `NpuMachine`: checked scalar load/multiply/add/store
  records lower to complete eight-element integer tensor layers. Unknown
  operations, incompatible tensor accesses and register-return records fail.
  `with_session` binds record entry to RNGD execution and guest tensor memory.
- Owned Linux `runtime::Session` and `rngd-infer` CLI for caller-provided
  tensors, repeated inference, firmware identity checks and bounded IPC waits.

The Rust generator emits ARM control instructions, TUC commands, DMA
structures and SFR configurations directly. There is **no Weaver, vendor
compiler, NUX runtime or CPU-inference fallback**. Signed bootstrap and
service firmware are external, hash-pinned inputs; they are not compiled or
redistributed by this crate.

Native RNGD execution and the Linux/QEMU numerical model agree on signed,
zero and exactly represented fractional fixtures. This is bounded support:
arbitrary graph/ONNX import, every hardware data type and execution mode,
complete nonfinite/subnormal semantics, full-chip peak throughput, Warboy
inference and other NPU/TPU execution are not implemented. The VM model implements the documented subset, not every RNGD
instruction or its cycle timing. See the single consolidated
[reverse-engineering specification](REVERSE_ENGINEERING.md) for methods,
field offsets, provenance, native results and limits.

## Use

Enable `linux` on x86_64 Linux with the RNGD 2026.3.1 driver. `Session::open`
requires a healthy idle chip and retains its reservation until drop.

```rust,no_run
use polytime_machine_npu::arch::furiosa::rngd::runtime::Session;
use std::time::Duration;

let boot = std::fs::read("furiosa-opt-bootloader.signed")?;
let firmware = std::fs::read("furiosa-opt-firmware.bin")?;
let mut npu = Session::open(2, &boot, &firmware, Duration::from_secs(10))?;
let input = [0x3f80_u16; 16]; // sixteen BF16 ones
let weights = [[0x3f80_u16; 16]; 8];
let output = npu.matvec(&input, &weights)?;
assert_eq!(output, [16.0; 8]);
// npu.mlp(&input, &first_8_by_16, &second_8_by_8)?;
# Ok::<(), Box<dyn std::error::Error>>(())
```

A floating-point graph keeps intermediate arithmetic on RNGD:

```rust,no_run
use polytime_machine_npu::arch::furiosa::rngd::{
    compute::{Program, Binary}, runtime::Session,
};
# fn run(npu: &mut Session) -> Result<(), Box<dyn std::error::Error>> {
let mut program = Program::new();
let weight = program.input()?;
let target = program.constant(2.0)?;
let error = program.binary(weight, target, Binary::Subtract)?;
let loss = program.binary(error, error, Binary::Multiply)?;
let updated = program.sgd(loss, &[weight], 0.1)?;
program.outputs(&updated)?;
let next_weight = npu.run_program(&program, &[0.0])?;
# Ok(())
# }
```

`Program::fft`, `csr_matvec`, `silu`, `gelu`, `mish`, `gradients` and `sgd`
produce graph values. `rngd-compute --emit DIRECTORY` writes their directly
encoded numerical fixtures for the VM runner. `rngd-network-probe --emit
DIRECTORY` does the same for variable dense networks. These conservative
scalar schedules establish functionality; they do not approach RNGD's
published full-chip throughput.

The CLI reads little-endian row-major BF16 files. Input contains one or more
16-value records; output contains eight little-endian FP32 values per record.
The first weight file is 8×16; the MLP's second weight file is 8×8.

```sh
cargo run -p polytime-machine-npu --features linux --example rngd-infer -- \
  2 /path/to/bootloader.signed /path/to/firmware.bin \
  dot inputs.bf16 weights.bf16 output.f32

cargo run -p polytime-machine-npu --features linux --example rngd-infer -- \
  2 /path/to/bootloader.signed /path/to/firmware.bin \
  mlp inputs.bf16 first.bf16 second.bf16 output.f32
```

The pretrained example expects the pinned Qwen3-0.6B config and BF16
safetensors described in the reverse-engineering specification. The recorded
native fixture uses token 9707 (`Hello`) and two generated tokens. That tested
revision took about 367 seconds/token on one PE and did not reproduce official
performance. The source now accepts comma-separated prompt token IDs, indexed
BF16 shards, untied output weights and up to 1,024 total prompt/generated tokens.
The complete acceptance receipt records passing synthetic Qwen3, Qwen2,
Llama and Granite decoders with sharded weights and multi-token prompts.
Mistral completed native generation; its CPU reference failed during tokenizer
dependency initialization, leaving that comparison incomplete. The reference
loader now selects the synthetic WordLevel tokenizer directly; this change has
compilation/source-review scope and awaits an authorized execution.

The whole acceptance result stands at **140 of 250 functional cases passed
(56.0%)**. The passing cases are the spectral training/inference model in VM
and native execution, pretrained Qwen3-0.6B, and 138 catalog models that each
generate tokens on RNGD and match an independent CPU reference, together with
the complete instruction-semantics verdict over all 128 encodable opcodes.
Decoders for the other 103 catalog models, the thirteen open hardware
requirements and matched published performance carry the rest. See
[`rngd-complete-acceptance-run-3.json`](tests/reference/rngd-complete-acceptance-run-3.json)
for the indivisible verdict and
[`rngd-instruction-semantics.json`](tests/reference/rngd-instruction-semantics.json)
for the instruction table and its evidence boundaries.

The direct encoders also build with `--no-default-features --lib` under
`no_std`. The all-feature example build and `no_std` build share the source
hashes recorded in [`rngd-current-build.json`](tests/reference/rngd-current-build.json).
Their logs are retained under `tests/reference/build-evidence/`; compilation
is separate from the whole native/VM acceptance result.

```sh
cargo run -p polytime-machine-npu --features linux --example rngd-qwen -- \
  2 /path/to/bootloader.signed /path/to/firmware.bin \
  /path/to/Qwen3-0.6B 9707 2 /tmp/qwen-native
python3 hack/polytime/furiosa-npu/validate-rngd-qwen.py \
  --model /path/to/Qwen3-0.6B --native-prefix /tmp/qwen-native \
  --output /tmp/qwen-comparison.json
```

The Python command independently checks full logits on CPU using Torch,
Transformers and NumPy. Those packages are not decoder dependencies.

`rngd-emit` writes raw directly generated tasks to stdout, without accessing
hardware. Its fixed example windows are described in the source; library
encoders accept caller-owned aligned device windows.

```sh
cargo run -p polytime-machine-npu --features std --example rngd-emit -- \
  mlp c010300000 c010400000 > model.bin
cargo run -p polytime-machine-npu --features polyasm,std \
  --example rngd-polyasm -- 3 > integer-pipeline.bin
```

`rngd-boot` remains a low-level research/probe executable. Its `dot-probe`
and `mlp-probe` modes compare complete native outputs with explicit fixtures;
other probe modes establish only their named transport/configuration contracts.

## Features and transport

Default features are empty: encoders, architecture selection, image layout,
PCI parsers and tensor task builders use neither `std` nor an allocator.
`std` enables sysfs discovery; `polyasm` enables the Polytime machine adapter;
`linux` enables the owned runtime, queue mappings and core DMA/ioctl support;
`tracing` enables discovery diagnostics. Cross-target no_std builds remain
available independently of the Linux runtime.

Discovery reads Warboy/RNGD management classes and PCI configuration headers,
including a VF's physical-function identity when exposed. It never rebinds
PCI devices. `Rings` uses `wasm-direct-core::Mmap` and `RegisterMap`, retaining
file/mapping ownership and enforcing whole-frame publication, ring bounds,
wraparound, backpressure and device ordering. The 2026.3.1 driver lacks the
older completion mmap interface, so the owned runtime uses driver io_uring
IPC and `wasm-direct-core` synchronous ioctl for DMA.

The core's default bitmask rings cannot represent RNGD's 127/255-slot queues;
those queues need modulo arithmetic and variable-size frames. The core's
VFIO/UIO PCI ownership path also differs from this vendor-driver interface.
These protocol-specific pieces therefore remain in the architecture module.

## Validation

```sh
cargo test -p polytime-machine-npu --no-default-features
cargo test -p polytime-machine-npu --all-features
cargo clippy -p polytime-machine-npu --all-features --all-targets --no-deps -- -D warnings
cargo check -p polytime-machine-npu --no-default-features --target wasm32-unknown-unknown
cargo check -p polytime-machine-npu --no-default-features --features polyasm --target wasm32-unknown-unknown
python3 hack/polytime/furiosa-npu/validate-npu-vm.py \
  --kernel /path/to/readable/vmlinuz \
  --numerical-python /path/to/python-with-unicorn
```

The VM runner builds the crate's minimal/all-feature harnesses and the
relevant core mmap tests, boots an actual x86_64 Linux guest under QEMU TCG,
and runs the emitted ARM tasks with bounded DMA/TUC/TRF/DPE/commit models
inside that guest. No SDK, physical NPU, KVM, network or persistent guest disk
is required. Requirements are Cargo, `ldd`, BusyBox, QEMU, a readable Linux
kernel, and Python with Unicorn 2.1.4 for the numerical suite.

The verified guest run passes **125 Rust tests, 215 numerical cases, 206
invalid-configuration rejections and 72 failure-path cases**. Queue wraparound,
corrupt configurations, busy queues and intermediate-layer timeout exits are
covered. Native evidence includes four successive inputs per session for both
matrix and multilayer inference, with all output bytes matching independent
reference calculations. Exact tensor bits and hashes are in
`tests/reference/rngd-neural-native.json`; VM records are alongside it.

To reproduce the complete native comparison on an authorized idle host:

```sh
python3 hack/polytime/furiosa-npu/validate-npu-native.py \
  --host furiosa-npu-sandbox --chip 2 \
  --bootloader /path/to/bootloader.signed --firmware /path/to/firmware.bin
```

The image paths are on the remote host. This builds the Rust CLI, stages only
its temporary files, compares all eight outputs for each of four inputs in
both modes, and removes its remote temporary directory.

## Sources

Image and transport contracts follow
[`furiosa-opt` revision 9b9cf0fdc78df00cdc430eae725a5ad9084a735e](https://github.com/furiosa-ai/furiosa-opt/tree/9b9cf0fdc78df00cdc430eae725a5ad9084a735e):
`abi/src/image.rs`, `ipc/src/entry.rs`, `device/dma/channel.rs`,
`device/engine/mmio.rs` and `abi/src/ring.rs` under `furiosa-opt-rt`.
Discovery follows the
[pinned device API](https://github.com/furiosa-ai/device-api/tree/bc3cabcf7a46f4882c26ce27b1ee981dcc6cc185/device-api/src/arch)
and [Linux PCI sysfs ABI](https://docs.kernel.org/PCI/sysfs-pci.html).
The hidden native lowering implementation's encoding details were recovered
through the methods and independent experiments documented in
[REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md).


The `instruction` module covers every variant in the pinned software serializer;
`operand` exposes 30 packed records; the original 28-record evidence covers 156 raw fields and two additional records follow static field loads. This is not a
claim of complete RNGD ISA execution support. See the consolidated reverse
engineering document for native failures, field provenance, and usable schedules.


A connected synthetic signal classifier executes DPE projection, FFT, nonlinear
features, sparse-head SGD and final inference with directly emitted ARM/TUC
bytes. Its ARM64 VM and RNGD outputs match an independent reference to maximum
absolute error `2.7822369352836773e-08`; the native workload takes 9,535 µs.
The exact evidence is in `tests/reference/rngd-virtual-model.json`, and the
method is in the consolidated reverse-engineering document. Whole-task
acceptance remains pending complete ISA, model-catalog and matched performance
coverage. The whole-task runner excludes standalone tests and opcode probes.
