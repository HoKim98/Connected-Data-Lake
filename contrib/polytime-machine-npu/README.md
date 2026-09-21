# NPU and TPU machine backends

`polytime-machine-npu` is an unfinished direct-code backend. Architecture
selection lives in `src/arch/`; Furiosa-specific contracts live under
`src/arch/furiosa/`, with separate Warboy and RNGD modules. Future NPU/TPU
families belong alongside `furiosa`, with their own instruction sets, image
formats and transports. No unimplemented accelerator is advertised as usable.

The current implementation provides:

- Read-only Warboy/RNGD discovery through driver management classes and PCI
  configuration headers, including VF `physfn` identity when exposed.
- Direct, allocation-free RNGD FOPT ABI-v1 image serialization, including
  multi-chip/cluster task columns, weight/stack/slot metadata and 256-byte
  alignment. No vendor serializer or external compiler is a dependency.
- Direct RNGD submission/completion headers and PDMA command/segment encodings.
- Recovered TUC ExecuteTensorUnit and DMA_W/WAIT words, TensorLoop DMA descriptors and native
  TRF write-row arguments, vector predicates, fixed-point cluster sources,
  and add/subtract, multiply and shift mode fields; see
  [reverse-engineering methods and evidence](REVERSE_ENGINEERING.md).
- RNGD PE routing and live queue mappings using `wasm-direct-core::Mmap`
  and `wasm-direct-core::sys::bus::RegisterMap` for volatile register access.
  Whole-frame submission and completion enforce the 127/255-slot rings,
  backpressure, wraparound, index bounds and device-memory ordering.

**Complete tensor program generation and VM inference are not implemented.**
The FOPT encoder accepts opaque task bytes; a well-formed image does not
establish that those bytes are executable. Queue tests model the published
transport using mapped files; they are not an NPU instruction emulator.
There is no Weaver, SDK compiler, NUX runtime or CPU-inference fallback.

## Features

Default features are empty. Image, transport, routing and PCI parsers use
neither `std` nor an allocator. `std` enables sysfs discovery. `linux` enables
Linux queue mappings and the existing `wasm-direct-core` mmap/runtime support.
The mapped ring API is available on little-endian Linux. `tracing` enables
`std` and device-discovery diagnostics.

```rust
use polytime_machine_npu::arch::furiosa::rngd::image::{Chunk, Image};

// Envelope example only: these bytes are test data, not tensor instructions.
let chunks = [Chunk { clusters: &[b"task-envelope-example"] }];
let image = Image {
    chips: 1, pes: 1, chunks: &chunks, weight: None,
    stacks: &[], slots: &[], inputs: &[], outputs: &[],
};
let mut encoded = vec![0; image.encoded_len()?];
image.encode(&mut encoded)?;
assert_eq!(&encoded[..4], b"FOPT");
# Ok::<(), polytime_machine_npu::Error>(())
```

`Rings::map` takes already reserved and bootstrapped driver file descriptors.
Its unsafe contract requires exclusive ownership of the host queue sides and
valid driver mappings. It retains the PE descriptor for the mapping lifetime.
It does not boot firmware, change PCI bindings or issue DMA transfers.
The ordinary discovery path never opens writable PCI configuration files.

## Validation

Read-only hardware inventory and the crate's native discovery example:

```sh
python3 hack/polytime/furiosa-npu/inspect-npu-host.py furiosa-npu-sandbox
cargo run -p polytime-machine-npu --features std --example discover
```

The inventory command runs Python over SSH and reports PCI bindings, device-node
permissions, available tools and `furiosa-smi info`. It neither reserves PEs nor
executes inference. The discovery example was run on the sandbox and found its
four RNGDs. RNGD's `device_state` is an error flag: zero means healthy; Warboy's
`alive` requires one.
The installed `2026.3.1` driver does not expose the completion-queue mmap
required by `Rings::map`. The `rngd-boot` example instead uses the driver's PE
IPC io_uring command and `wasm-direct-core` ioctl calls. On the sandbox it
verified firmware DMA readback, boot and initialization. This is a hardware
transport probe, not the tensor execution runtime. See the
driver compatibility evidence in [REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md).

On an idle x86_64 Linux RNGD host, with the pinned upstream prebuilt images:

```sh
cargo run -p polytime-machine-npu --features linux --example rngd-boot -- \
  2 /path/to/furiosa-opt-bootloader.signed /path/to/furiosa-opt-firmware.bin
```

The probe takes an exclusive advisory lock on the chip's `dmar` node, requires
all PEs idle, uses PE0, and releases it when it exits. Omitting the firmware
argument checks the bootloader's `BadRange` response. The probe retains one
24-byte IPC allocation until process exit so a failed submission cannot free
memory still accessible to the kernel.
The optional final `image-probe` argument checks a deliberately invalid FOPT
image and has received the expected `BAD_IMAGE` reply on hardware. The
`task-probe` argument emits and executes a 16-byte AArch64 coroutine exit;
this has returned a successful `Launched` response on npu2. The example checks
the firmware SHA256 before device access because the switch address is version
specific. An optional following file replaces the task bytes for experiments;
use an external timeout for such inputs. `dma-probe` generates a TUC DMA_W
and WAIT task and verifies a 32-byte device-to-device copy through independent
host readback; this passes on npu2. None of these probes verifies inference.

```sh
cargo test -p polytime-machine-npu --no-default-features
cargo test -p polytime-machine-npu --all-features
cargo clippy -p polytime-machine-npu --all-features --all-targets --no-deps -- -D warnings
cargo check -p polytime-machine-npu --no-default-features --target wasm32-unknown-unknown
python3 hack/polytime/furiosa-npu/validate-npu-vm.py --kernel /path/to/readable/vmlinuz
```

The VM script builds both NPU feature configurations and the relevant core
mmap tests, packages their actual test executables in a temporary initramfs,
and runs them in an x86_64 Linux guest under QEMU TCG. It fails on a failed
harness, timeout, failed QEMU process or missing success marker. Requirements:
Cargo, `ldd`, BusyBox, QEMU and a readable Linux kernel. No SDK, NPU, KVM,
network or persistent guest disk is used.

`tests/reference/rngd-image.hex` was independently checked against the upstream
ABI serializer and parser. Its accompanying oracle source records that
comparison. It contains ASCII tasks, not precompiled inference programs.

## Public ABI sources and remaining work

The implementation follows
[`furiosa-opt` revision 9b9cf0fdc78df00cdc430eae725a5ad9084a735e](https://github.com/furiosa-ai/furiosa-opt/tree/9b9cf0fdc78df00cdc430eae725a5ad9084a735e):

- `furiosa-opt-rt/abi/src/image.rs`: FOPT field widths, ordering and alignment.
- `furiosa-opt-rt/ipc/src/entry.rs`: transport header bitfields.
- `furiosa-opt-rt/src/device/dma/channel.rs`: PDMA commands and descriptors.
- `furiosa-opt-rt/src/device/engine/mmio.rs`: BAR/queue offsets and PE routing.
- `furiosa-opt-rt/abi/src/ring.rs`: ring protocol and memory-ordering requirements.

Discovery follows the
[pinned device API](https://github.com/furiosa-ai/device-api/tree/bc3cabcf7a46f4882c26ce27b1ee981dcc6cc185/device-api/src/arch)
and [Linux PCI sysfs ABI](https://docs.kernel.org/PCI/sysfs-pci.html).

The public vISA documents describe tensor engine operations. The examined
[`furiosa-opt-lower` source](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-lower/src/lib.rs)
identifies its implementation as a prebuilt hidden library. The examined
sources do not establish the tensor instruction bit encodings needed for an
independent native emitter. The runtime's public design also uses prebuilt
signed firmware. Neither is replaced by an invented instruction format here.

To finish the backend, native instruction encodings and task-entry conventions
must be established, an emitter and inference runtime implemented, and emitted
tensor programs verified in an instruction-level VM or a passthrough guest.
Passing the contract suite below that boundary does not complete that work.

## Core transport reuse

Device mappings and their lifetimes use `wasm-direct-core::Mmap`. Volatile
MMIO reads and writes use its `RegisterMap`; the core now exposes an unsafe
constructor for an existing driver mapping. Architecture-specific fences
and RNGD queue framing remain in this crate.

The core's `SubmissionQueueRef` and `UpperRing` defaults wrap with a bitmask.
RNGD's 127-slot submission and 255-slot completion protocols need modulo
arithmetic and whole variable-length frames, so those defaults cannot
represent these hardware rings. Similarly, `PciDevice::open` binds VFIO/UIO
and maps BAR0; the current RNGD path needs its vendor driver and BAR2/PE
nodes. Read-only discovery therefore does not call that ownership-changing
API. Future native DMA submission should integrate the core's eDMA driver
facilities when its driver command contract is implemented.
