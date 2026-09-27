# BF16 8×16 PolyASM Contraction: VM Execution Record

## Execution contract

The [fixture producer](../../../examples/rngd-matvec-polyasm-fixture.rs) emits one PolyASM record. It contracts sixteen FP32 input elements against eight rows of sixteen FP32 weights, in row order, and writes eight FP32 sums. All fixture operands have exact BF16 representations. The RNGD selector proves the loop shape, emits a 3,584-byte task, and the bound `NpuMachine::enter` validates that task byte for byte against the direct `dot::task` encoder. It packs the weights into the 2,048-byte TRF layout, executes that task through the VFIO owned session, compares each device result with the sequential FP32 PolyASM result, then publishes the 32-byte guest output.

The host guest-memory bindings are input `0`, output `64`, scratch `96`, and weights `256`. The device input, output, and weight addresses are `0xc010300000`, `0xc010400000`, and `0xc010600000`. The entry registers are `r0=0`, `r1=64`, and `r2=256`.

## Pinned fixture

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `matvec.poly` | 16,224 | `fb02ad19d50ee95cf53e5590d8658d0ce33a6dc811d20316a519fa4bdd4e3a15` |
| `matvec.memory` | 65,536 | `31f392470f2fb70ef9b1709301f80544801439ddfac704860ac7a4e6cb337d63` |
| `matvec.expected` | 32 | `361c52f13b474056d05a781abac95850c5229d4da95651009102066c1bf7b344` |

The expected FP32 output is `(-3, -39, 42, 6, 15, -21, -57, 24)`. The fixture producer derives these values from the row-major weights and input vector. The [whole-task acceptance runner](../../../../../hack/polytime/furiosa-npu/validate-rngd-end-to-end.py) regenerates the artifacts, checks their pinned digests, reconstructs the FP32 reference from the guest-memory bytes, runs `wasm-direct` inside a Linux VM, and compares the complete output memory with the expected memory.

## VFIO VM execution

The audited guest ran with QEMU KVM, Intel IOMMU, and a VFIO-passed physical RNGD function `0000:9e:00.0`. The guest loaded the pinned signed bootloader and firmware and invoked:

```sh
wasm-direct run --machine rngd --machine-npu-pci "$NPU_PCI" \
  --machine-register r0=0 --machine-register r1=64 \
  --machine-register r2=256 --machine-npu-guest-weights 256 \
  --machine-memory /tmp/matvec.memory \
  --machine-memory-output /tmp/matvec.output \
  --machine-npu-bootloader /tmp/furiosa-opt-bootloader.signed \
  --machine-npu-firmware /tmp/furiosa-opt-firmware.bin \
  /tmp/matvec.poly
```

The [audited VM log](/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/bf16-audited-9e.log) records guest command 7 with `rc=0`; guest command 8 compared `matvec.output[64:96]` byte for byte with `matvec.expected` and returned `rc=0`. The host restored its official RNGD driver after the VM run. The log SHA-256 is `8a8eec5f1712afc180f5cc79b2e0a2d34885d8287bd689f966324da71531b7b6`; the VM executable SHA-256 is `d47aec27f9900876979335295659adde932606e24c1140555b47e372380f00f2`. The audited [selector source](../../../src/arch/furiosa/rngd/machine.rs) SHA-256 is `a5bd89dfc3e855d64b3dc7723fd648a6547758097a43c21fe207137c83f6713e`.

This record establishes one direct BF16 contraction, task submission, DMA readback, and exact result for the specified fixture. The complete ISA semantics, whole-model execution, and published model latency remain separate acceptance clauses in the whole-task runner.

## Official checkpoint tile

A second VM run used the same pinned `matvec.poly` task with tensor bytes derived from `furiosa-ai/gpt-oss-120b`, shard `model-00009-of-00014.safetensors`, tensor `model.layers.0.self_attn.k_proj.weight`, rows `0..8` and columns `0..16`. The [tile manifest](/mnt/build/polytime-npu-work/gpt-oss-k-proj-tile-0/manifest.json) records its source identity and layout. Its guest-memory SHA-256 is `9feb591be85d322f73b68fff47ea0021e143b1c20deb663bb61966acf0aedab6`; its expected 32-byte FP32 output SHA-256 is `8210c71fc4b849c56a87696955bc9c3c18c5948c39d06448448ad8fce9a9c5cb`.

The [checkpoint tile VM log](/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/gptoss-tile-9e.log) records `wasm-direct run --machine rngd --machine-npu-pci` as guest command 7 with `rc=0`, exact output comparison as command 8 with `rc=0`, and host driver restoration. Its SHA-256 is `62181445aaef3c8ed1ffb168c30ab9cbae7f213ec126ae3d2e700f56b6e73a69`. This proves the specified checkpoint tile through the canonical PolyASM task. The separate compiler-generated guest `contract_tile_8x16` record remains subject to shape and ABI proof before its marker can place that function on RNGD.
