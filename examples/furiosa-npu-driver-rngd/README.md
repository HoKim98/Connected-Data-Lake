# FuriosaAI RNGD driver

An RNGD Linux kernel driver built on `wasm-direct-core`, and a QEMU runner
that builds and boots it. The TCG VM workflow exercises module load, PCI
registration, synthetic character devices and teardown. The isolated
9e:00.0 KVM/VFIO workflow exercised management commands, installed
`furiosa-smi info` and `ps`, corrected hwmon power, local PDMA readback,
a PE firmware upload and a PE-backed PolyASM marker whose 32-byte FP32
result matched exactly.
Its host wrapper restored the original PCI driver after the VM exited.
The e3:00.0 Linux KVM/VFIO workflow also loaded the published
`furiosa-ai/Qwen2.5-0.5B-Instruct` FXB and served four 14-prompt-token,
one-completion-token HTTP 200 responses. Its three shared cURL requests took
0.025721, 0.027315 and 0.031757 seconds. The response bodies and CSV live
in [`evidence/qwen-own`](evidence/qwen-own), with per-request and module
digests in [`bench.csv`](bench.csv).
An earlier 0.1.0 PE completion worker served the same published Qwen FXB
through three warm e3 Linux KVM/VFIO HTTP requests in 0.021979, 0.021860
and 0.021811 seconds. Each response returned HTTP 200, one completion token
and `Hello`. The matching module, initramfs, request and response digests
are in [`bench.csv`](bench.csv); the complete method and PCI scheduling
record are in [`REVERSE_ENGINEERING.md`](REVERSE_ENGINEERING.md).
The current PE path omits console output on each normal io_uring submission.
Three identical warm requests returned HTTP 200, `Hello`, and 14-to-1 token
usage in 0.020485, 0.020274, and 0.019988 seconds; the median is 0.020274
seconds. The [raw request and responses](evidence/qwen-e3-pe-quiet-20260924/manifest.json)
and the [NPU queue timing](evidence/qwen-e3-pe-timing-20260924/manifest.json)
record the exact conditions and module digests.
The official `sudo furiosa-smi ps` command returned code 0 while that
Qwen server owned e3 and identified its PID, `npu0:[0, 7]` core span and
command line. The subsequent SG DMA module mapped user pages directly and
served the official Qwen model through one HTTP 200, 14-to-1-token request.
The direct transfer segments, CLI output and source digests are in the same
[reconstruction record](REVERSE_ENGINEERING.md).
Multi-card peer DMA has a separate acceptance gate in
[the validation guide](VALIDATION.md). The earlier
e4:00.0 timeout and recovery are documented in
[the reconstruction record](REVERSE_ENGINEERING.md).

## Four-card GPT-OSS serving

`tools/run-custom-gpt-oss-vm.sh` assigns four RNGD PCI functions to one
Linux KVM guest, loads this module, and starts FuriosaAI's published
GPT-OSS-120B TP32 FXB through the installed SDK. The VM stages a 1 GiB
four-channel DMA readback before server startup. The current four-card
execution reached model placement and PE communication. The script restores
each host PCI binding at VM exit.

The model directory can be placed in a read-only ext4 image. QEMU attaches
that image through `virtio-blk`; the guest mounts it over the model path
inside the 9p host-root view. The following commands run on the dedicated
four-card Linux VM host after the model and staged driver artifacts are in
place:

```sh
truncate -s 80G /mnt/build/custom-gpt-oss-vm/model.ext4
mkfs.ext4 -F -q -m 0 -N 65536 -O ^has_journal -L RNGD_MODEL \
  -d /mnt/build/models/furiosa-ai/gpt-oss-120b \
  /mnt/build/custom-gpt-oss-vm/model.ext4
sudo -n bash /mnt/build/custom-gpt-oss-vm/run-custom-gpt-oss-vm.sh prepare
sudo -n env RNGD_MODEL_DISK=/mnt/build/custom-gpt-oss-vm/model.ext4 \
  bash /mnt/build/custom-gpt-oss-vm/run-custom-gpt-oss-vm.sh serve
```

The serving VM uses 64 vCPUs by default on the 128-thread RNGD host.
`RNGD_SERVE_CPUS` selects a value from 16 through the host's online CPU
count. The timed-poll module bounds each DMA completion by one second of
monotonic time and checks at 100–200 microsecond intervals. The four-card
model image and PCI functions stay inside the guest throughout serving.
The measured own-driver DMA outputs, source paths and digests are in
[`bench.csv`](bench.csv).

The 2026-09-24 bounded four-card run used module SHA-256
`4c810321dd632f3f09c749a4cb43195fd05370568e1c04a2b1fe0c85afde8a38`
and initramfs SHA-256
`b7b6fef636949d2b821156a87cf34e98a295915b0429233cb8b3e5c367911456`.
Its local channel completions accumulated 17,885,888,128 model bytes across
four RNGD cards by guest uptime 425.48 seconds. The bounded run then
restored all four host bindings. The console is
[`evidence/gpt-oss-own-4card-20260924/serve.log`](evidence/gpt-oss-own-4card-20260924/serve.log),
SHA-256 `5c1834f6bbdbb2b0fa5c5b43d26b4092978758ab305f6aca7b12dc89ff2367d0`.
This run reached model loading; its first HTTP response is a later serving
milestone.

## Remote PDMA channel

The 0.1.0 kernel module implements the installed remote-channel
`_IOWR('R', 1, unsigned long)` ATS control, remote `read_iter` and
`write_iter`, and remote scatter opcode 0. Remote iterator iovec bases are
peer DMA IOVAs, while file positions address local HBM. The driver confines
peer IOVAs to the active DMAR BAR4 maps and programs translated PCIe TLP
type 5 when ATS is enabled. The source-stamped module SHA-256 is
`cd2ce6d5c5deb61d1fe3c5b1b9baf4cf65e01903e2d38547d25b08340bc4bd7c`;
its `.modinfo sources` digest is
`89a82c2cb01d737147fdce6d91214f69bdfbeed121c4c40bae91666404659617`.
A PCI-free Linux TCG VM loaded and unloaded the module and executed
[`tools/probe-remote-ats.c`](tools/probe-remote-ats.c): ATS values 1 and 0
returned success, and value 2 returned `EINVAL`. The guest printed
`REMOTE_ATS_IOCTL_1_2_0_OK`; its console is
[`evidence/remote-ats-tcg-20260924/ioctl-boot.log`](evidence/remote-ats-tcg-20260924/ioctl-boot.log),
SHA-256 `620fed34fc5483145b5bedb2ab3c09a56782ee85bf49abcc3b169c891e9d95b6`.
[`tools/run-peer-pdma-9d-e3-vm.sh`](tools/run-peer-pdma-9d-e3-vm.sh)
assigned 9d and e3 to one Linux KVM/VFIO guest. Its
[`tools/probe-peer-dma.c`](tools/probe-peer-dma.c) saved each card's 4 KiB
HBM span, installed a two-card DMAR group, copied local HBM to the peer
through `read_iter`, copied peer HBM back through `write_iter`, compared both
payloads byte for byte, and restored the original HBM spans. The guest
printed `PEER_FORWARD_EXACT=1`, `PEER_REVERSE_EXACT=1`,
`PEER_HBM_RESTORED=1`, and `PEER_PROBE_RC=0`. Both host card bindings returned
to `furiosa_rngd`. The raw console is
[`evidence/peer-pdma-9d-e3-20260924/boot.log`](evidence/peer-pdma-9d-e3-20260924/boot.log),
SHA-256 `6d5dc5ca8caa220b3948bba145067fe02165fe11d66b980b178877c3c613f81e`.

## DMA-BUF PDMA

The 0.1.0 driver also accepts local io_uring opcodes 3 and 4. It acquires a
DMA-BUF fd, attaches it to the PCI function, maps its SG table in the
transfer direction, moves the requested spans through PLDA and releases the
attachment after completion. The module imports Linux's `DMA_BUF` symbol
namespace and carries SHA-256
`75ad450069db1949f74e75ae08d13aee66dd94ac6a31cc18bd31e48a4cc8a2d0`.
[`tools/run-dmabuf-e3-vm.sh`](tools/run-dmabuf-e3-vm.sh) placed e3 in a
Linux KVM/VFIO guest. Its
[`tools/probe-dmabuf-pdma.c`](tools/probe-dmabuf-pdma.c) allocated a 4 KiB
system DMA heap buffer and exercised both commands. The CQE results were
zero; comparisons with the local HBM payloads were exact in both directions.
The probe restored the saved HBM bytes and the VM restored e3 to the host
driver. The raw console is
[`evidence/dmabuf-e3-20260924/boot.log`](evidence/dmabuf-e3-20260924/boot.log),
SHA-256 `6da1d9c9cd7894d969254793bdfa261904bb1da32995e3c28c9d90b72da418eb`.

The same opcodes also complete on an `IORING_SETUP_IOPOLL` ring. The
driver executes the PLDA transfer on io-wq and its `uring_cmd_iopoll`
callback publishes the CQE. The e3 Linux KVM/VFIO guest printed CQE
result zero and exact 4 KiB comparisons for both opcode 4 and opcode 3,
then restored HBM and the host binding. The shared ring submits each SQE
before its separate poll call.
[`tools/run-dmabuf-iopoll-e3-vm.sh`](tools/run-dmabuf-iopoll-e3-vm.sh)
and [`tools/probe-dmabuf-iopoll.c`](tools/probe-dmabuf-iopoll.c) carry the
workflow. Module SHA-256:
`c3a1bf22fe73937bcdf46f9ec1dba18f282cc520bed8e30c536fda10097b56c8`;
raw console:
[`evidence/dmabuf-iopoll-e3-20260924/boot.log`](evidence/dmabuf-iopoll-e3-20260924/boot.log),
SHA-256 `afe91ab1e47d3ded7f4c28a47c9b7a2a081061ad89486b4f55f4128b2fdd0ed1`.

## P2PMEM mmap

The 0.1.0 driver registers BAR4 as a P2PDMA provider and exposes its
47.5 GiB allocation through the peer-memory node. The mmap path maps
the allocated BAR4 physical frames with uncached PCI page attributes.
[`tools/run-p2pmem-e3-vm.sh`](tools/run-p2pmem-e3-vm.sh) ran one Linux
KVM/VFIO guest on e3. Its
[`tools/probe-p2pmem-mmap.c`](tools/probe-p2pmem-mmap.c) read GET_INFO,
mapped a shared 4 KiB span, wrote and read a byte pattern exactly, then
restored every original byte. The guest emitted `P2PMEM_MMAP_OK`,
`P2PMEM_WRITE_READ_EXACT=1`, `P2PMEM_RESTORED=1` and `P2PMEM_PROBE_RC=0`.
The host binding returned to `furiosa_rngd`. The module SHA-256 is
`1258021f6cd94b53fc6d61d508c85d0b4e9d4b140bbd9c7c3ee086f82b4935c7`;
the raw console is
[`evidence/p2pmem-e3-20260924/boot.log`](evidence/p2pmem-e3-20260924/boot.log),
SHA-256 `cfdbd38ea1bfd947622d11bd787d46353d6801863d35ab2f494ec4895b3e3cab`.
The later e3 VM also called GET_DISTANCE with its own BDF and received
distance `0`. Its mmap read/write/restore remained exact and its host
binding returned to `furiosa_rngd`. This combined UAPI console is
[`evidence/p2pmem-distance-e3-20260924/boot.log`](evidence/p2pmem-distance-e3-20260924/boot.log),
SHA-256 `fd6635e2d171cf3a5703c8d35b662b146d985819298e508bcd062ef6a155a4b8`;
its module SHA-256 is
`c3a1bf22fe73937bcdf46f9ec1dba18f282cc520bed8e30c536fda10097b56c8`.

`tools/run-official-gpt-oss-vm.sh prepare` assembles a separate Linux VM
image with the installed official module for direct comparison of the
serving environment. Its prepared image lives at
`/mnt/build/official-gpt-oss-vm/initramfs.cpio.gz`. The existing official
HTTP output contains 20 successful requests in
`contrib/polytime-machine-npu/tests/reference/hf-baseline/gpt-oss-120b-official.csv`.

`OFFICIAL_VM_MODEL_DISK_READY`, `OFFICIAL_VM_DRIVER_READY`,
`PDMA_URING_EXACT=1`, `PDMA_URING_RESTORED=1`, and
`CUSTOM_DRIVER_HTTP_POST_OK` name the serving workflow's stage outputs in
`/mnt/build/custom-gpt-oss-vm/serve.log`. The current four-card log records
the DMA and model-loading stages.

## One-card Qwen HTTP serving

`tools/run-custom-qwen-vm.sh` binds e3:00.0 to a Linux KVM/VFIO guest,
loads `furiosa_rngd.ko` 0.1.0 and starts FuriosaAI's published Qwen FXB
through `furiosa-llm serve`. The exact 14-token request is
[`tools/qwen-one-token-14-request.json`](tools/qwen-one-token-14-request.json).
The common cURL script at
`hack/polytime/furiosa-npu/measure-gptoss-common-curl.sh` writes response
bodies, SHA-256 digests, HTTP status, first-byte time and total time for
three requests. The guest returned `model=furiosa-ai/Qwen2.5-0.5B-Instruct`,
`usage.prompt_tokens=14`, `usage.completion_tokens=1` and `Hello` in every
response. The host restored e3:00.0 to `furiosa_rngd` after QEMU exit.
The runner then built a source-stamped 0.1.0 module with SHA-256
`4c810321dd632f3f09c749a4cb43195fd05370568e1c04a2b1fe0c85afde8a38`
and `.modinfo sources`
`a46b4ff9ba9da1345b6f4cae58fbed12b1b3b22468daf7f8bef1a46864413998`.
Its provenance check matched 155 kernel-to-freestanding names and 169
exports. A Linux TCG VM loaded this module, opened its synthetic management
node, unloaded the module and powered off. The full console is
[`evidence/tcg-async/boot.log`](evidence/tcg-async/boot.log), SHA-256
`bf9cac6f6a07f95bcd39e5743cd16c12bb49f5fec07a225e798f5700fd1396f6`.

The patched-source 9d:00.0 workflow is
`tools/run-official-qwen-9d-vm.sh`. Its guest first sends PE deinitialization
ID 103 for masks `0x0f` and `0xf0` through the independent driver, unloads
that module, then loads the separate 2026.3.1 vendor-source module. Both
deinitialization responses carried status zero. The vendor-source module
with the PLDA completion-control patch served the same Qwen request with
HTTP 200 and one output token. Its isolated shared cURL loop returned three
HTTP 200 bodies in 0.025225, 0.022789 and 0.022553 seconds; raw outputs
reside in [`evidence/qwen-official-patch`](evidence/qwen-official-patch).
This branch carries the
`official_source_vm_patch_preflight` provenance label; its source change and
artifact digests appear in [REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md).
`tools/run-official-qwen-9d-original-vm.sh` carries the unmodified 2026.3.1
module into a separate 9d VM. After the same PE retirement preflight, its
Qwen loader emitted DMA channel-2 status `0x0`, control `0x30023a9` and
PE error `-5`; its console is in
[`evidence/qwen-official-original`](evidence/qwen-official-original).

```sh
just example furiosa-npu-driver-rngd
```

## Two halves, two compilers

A kernel module cannot be the crate that consumes `wasm-direct-core`
directly. kbuild passes `--sysroot=/dev/null` and a fixed `-Zallow-features`
list, while `wasm-direct-core` opens with some forty other `#![feature(...)]`
lines, so no single compiler invocation carries both. The two halves meet in
the linker.

| Half | Source | Compiler | Target |
| --- | --- | --- | --- |
| Freestanding | `guest/src/*.rs` | the workspace toolchain | `x86_64-unknown-none` |
| Kernel | `guest/src/kmod/*.rs` | Ubuntu `rustc 1.91.1` | the kernel module tree |

`cargo` builds the freestanding half as a static archive, `ld -r` folds the
archive into one relocatable object, and kbuild links that object beside the
Rust-for-Linux half. The symbols the fold keeps are read from the archive, so
a driver function added to any guest module reaches the kernel half with no
change to the runner.

## Driver streams and transport modules

Five streams pair freestanding code with kernel code.

| Stream | Freestanding | Kernel | What it owns |
| --- | --- | --- | --- |
| identity | `guest/src/identity.rs` | `guest/src/kmod/identity.rs` | PCI match, probe, remove, the hwmon chip and its channels |
| node | `guest/src/node.rs` | `guest/src/kmod/node.rs` | the character devices under `/dev/rngd` and their open, release and mmap |
| transfer | `guest/src/transfer.rs` | `guest/src/kmod/transfer.rs` | DMA channels, descriptors, interrupts and completion |
| manage | `guest/src/manage.rs` | `guest/src/kmod/manage.rs` | `pe_occupancy`, `device_state`, the holder table and release on exit |
| serve | `guest/src/serve.rs` | `guest/src/kmod/serve.rs` | multi-card discovery, the element span, firmware staging and window programming |

`guest/src/kmod/admin.rs` owns the per-function BAR0 management queue shared
by the management and local channel nodes. It stops further queue submissions
after a timeout or malformed completion.
`guest/src/kmod/pe.rs` owns uploaded PE firmware metadata, coherent host
completion queues, ID 1/102/103 lifecycle and asynchronous PE IPC. Its
opcode-1 `io_uring_cmd` and opcode-0x80 PE PDMA paths served a published
Qwen FXB in the e3 Linux guest. The PE capability ioctl advertises the
implemented io_uring command path. `guest/src/kmod/peer.rs` maps
remote BARs, programs management ID 5 and protects their DMA IOVAs through
the dmar group lifetime.

`guest/src/lib.rs` carries what all five share: the refusal vocabulary, the
kernel-boundary encodings and the page geometry `wasm-direct-core` supplies.
Every stub in a stream module answers an unserved contract with a value, so
no path in this crate ends in a panic.

## Commands

| Command | What it does |
| --- | --- |
| `toolchain` | unpacks the kernel compiler and builds the private objtree mirror |
| `shim` | builds the freestanding archive and folds it into one object |
| `module` | writes the kbuild inputs and builds `furiosa_rngd.ko` |
| `build` | runs the three above, which is the default run |
| `vm` | boots a QEMU guest and loads the module there |
| `report` | prints one row per driver function with the level it reached |
| `verify` | tests the folded object and the module a work directory carries |

`vm --vfio-pci DDDD:BB:SS.F` passes an RNGD function that the host has
already assigned to `vfio-pci` into a KVM guest. The runner reads the PCI ID
and driver binding before boot and checks that every passed function binds to
`furiosa_rngd` inside the guest. Host driver assignment stays under the VM
operator's control. A VM run with no passed function uses QEMU TCG.

`report` uses the successful VM run's `module.receipt`, which records the
module SHA-256 and run token. A rebuilt module receives a fresh report after
its next VM run.

`vm --module-sha256 SHA256` runs an exact module transferred from a separate
builder. This mode checks the bytes, the source manifest stamp and the guest
kernel release from `vermagic`, so an isolated VM host needs only the runner,
module, kernel image and BusyBox. The local `build` and `verify` commands
establish the digest before transfer.

`vm --guest-memory-mib 8192` reserves explicit guest RAM when an initramfs
carries a large model or executable. The runner checks the value against its
archive-derived minimum before QEMU starts. The 8 GiB marker VM receipt is
in [VALIDATION.md](VALIDATION.md).

Every generated artifact lands under `--work-dir`, outside the source tree,
including the kbuild makefile and the module sources kbuild compiles. The
example carries one host-side `tools/vfio-vm-once.sh` script for exclusive
PCI assignment, guest checks and host driver restoration.

## Three tests every build passes

`core` ships as one code generation unit, so its archive member defines every
symbol `core` has, and `ld -r` takes a member whole. One reference from the
freestanding half into that member therefore carries all of `core` into the
module, `core::fmt::float::float_to_decimal_common_exact::<f16>` among it,
whose jump table objtool cannot follow: it answers `can't find switch jump
table` and no module is written. The freestanding half answers every unserved
contract with a value and ends no path in a panic, so it names no symbol that
member defines, and the `shim` command refuses a fold that does, naming the
call that asks. The same step prints which archive members reached the link,
which is four of four hundred and forty-eight when the contract holds.

The kernel half calls the freestanding half by name across the linker. The
`module` command reads the names the kernel half declares and the names the
folded object defines before kbuild runs, and refuses the pair when a name is
missing, naming it, in place of modpost's `"rngd_manage_health_source"
[furiosa_rngd.ko] undefined!` after every compile has run.

The module carries the digest of its own inputs. The build writes
`sources.manifest`, which names every source and the folded object with that
input's SHA-256, and assembles the SHA-256 of that manifest into `.modinfo`,
where `modinfo` prints it as `sources`. The `vm` command reads that digest
back out of the module and recomputes it from the tree, so a module built from
other inputs is refused before a guest boots, which one `touch` on the module
no longer hides.

## Levels

Three levels stand apart and the report keeps them apart. A function that
compiles is not one that loads, and one that loads is not one that works. A
function reaches `works in the guest` only when the guest printed the marker
that function owns.

## The guest is where tests run

A module load on the build host collides with whatever that host already
carries, including real accelerators and other work. Every load, every unload
and every device touch belongs to the QEMU guest the `vm` command boots. A
result obtained on the build host is void even when it is correct.

## Two facts the host build depends on

The kernel headers package carries a dangling `rust` symbolic link, and the
package that would fill it unpacks elsewhere, so the `toolchain` command
builds a private mirror whose one `rust` entry points at the unpacked tree.
The kernel also demands Ubuntu's own `rustc 1.91.1`, whose version string
`CONFIG_RUSTC_VERSION_TEXT` records; another 1.91.1 answers `found crate
compiler_builtins compiled by an incompatible version of rustc`. The command
unpacks that compiler under the work directory and installs nothing.

## BAR4 DMA-BUF export

The 0.1.0 BAR4 node accepts the installed `NPU_BAR_EXPORT_DMABUF` ioctl
(`_IOWR('N', 1, packed 20-byte region)`). It exports an aligned HBM span
starting at or above the 256 MiB BAR4 offset. The exported fd supports
uncached shared mmap and DMA-BUF attachment through a one-entry PCI DMA
scatterlist. The module pins the PCI function until the last fd closes.
`NPU_BAR_GET_INFO` reports BAR physical start and byte size.

[`tools/run-bar-dmabuf-e3-vm.sh`](tools/run-bar-dmabuf-e3-vm.sh) bound e3
inside a Linux KVM/VFIO guest. The 4 KiB exported fd mapped BAR4 at
256 MiB plus 8 KiB, returned the written bytes exactly, and restored the
original bytes. The guest emitted `BAR_DMABUF_PROBE_RC=0`; the host driver
returned to `furiosa_rngd`. The module SHA-256 is
`55ff0155c514870f54401050088cd9849a43b3a90ad87cc529c501dfdda38547`.
The raw console is
[`evidence/bar-dmabuf-e3-20260924/boot.log`](evidence/bar-dmabuf-e3-20260924/boot.log),
SHA-256 `2fa29545b3157cb480264d6875c86ff73b69cbf2afa4f49fe3a963807fb549ab`.

The companion [`tools/run-bar-dmabuf-pdma-e3-vm.sh`](tools/run-bar-dmabuf-pdma-e3-vm.sh)
used the same exported fd as a PCI DMA-BUF attachment. Local PLDA opcode 4
copied 4 KiB from the exported HBM page to a second HBM page, and opcode 3
copied 4 KiB back. Both io_uring completion values were zero, both byte
comparisons were exact, both pages were restored, and e3 returned to its
host driver. The raw console is
[`evidence/bar-dmabuf-pdma-e3-20260924/boot.log`](evidence/bar-dmabuf-pdma-e3-20260924/boot.log),
SHA-256 `080bc74a86af3dae08354f3a5c1c7cb7cd8f92ce8a6dec65a136c6c7adb8b41e`.

The same module then served the published
`furiosa-ai/Qwen2.5-0.5B-Instruct` FXB through the official
`furiosa-llm serve` command in a separate e3 Linux KVM/VFIO guest.
The shared 14-prompt-token request returned HTTP 200, one completion token,
and `Hello`. The raw response and console are under
[`evidence/qwen-bar-dmabuf-e3-20260924`](evidence/qwen-bar-dmabuf-e3-20260924).
The host binding returned to `furiosa_rngd`. The 0.038799-second cURL value
occupies a `functional_preflight_concurrent` row in [`bench.csv`](bench.csv)
because 9e and e4 had concurrent Qwen work.
