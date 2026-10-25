# FuriosaAI RNGD driver

An RNGD Linux kernel driver built on `wasm-direct-core`, and the runner that
builds it, boots it in a QEMU guest and measures it on the NPU node against
the vendor stack. The interface the driver follows is recorded in
[management and firmware upload](../../contrib/polytime-machine-npu/docs/furiosa/rngd/DRIVER_INTERFACE.md),
[PE groups and peer DMA](../../contrib/polytime-machine-npu/docs/furiosa/rngd/DRIVER_PE_PEER.md)
and [PLDA channels and memory export](../../contrib/polytime-machine-npu/docs/furiosa/rngd/DRIVER_CHANNELS.md).

## Two halves, two compilers

kbuild passes `--sysroot=/dev/null` and a fixed `-Zallow-features` list,
while `wasm-direct-core` opens with some forty other `#![feature(...)]`
lines, so the two halves of the driver meet in the linker.

| Half         | Source                | Compiler                | Target                 |
| ------------ | --------------------- | ----------------------- | ---------------------- |
| Freestanding | `guest/src/*.rs`      | the workspace toolchain | `x86_64-unknown-none`  |
| Kernel       | `guest/src/kmod/*.rs` | Ubuntu `rustc 1.91.1`   | the kernel module tree |

`cargo` builds the freestanding half as a static archive, `ld -r` folds the
archive into one relocatable object, and kbuild links that object beside the
Rust-for-Linux half. The fold keeps every symbol the archive defines under
`rngd_` and `wasm-direct::runtime`, so a driver function added to any
freestanding module reaches the kernel half through the same build.

## Driver streams

Four streams pair freestanding code with kernel code.

| Stream   | Freestanding            | Kernel                       | What it owns                                                          |
| -------- | ----------------------- | ---------------------------- | --------------------------------------------------------------------- |
| identity | `guest/src/identity.rs` | `guest/src/kmod/identity.rs` | PCI match, probe, remove, the hwmon chip and its channels             |
| node     | `guest/src/node.rs`     | `guest/src/kmod/node.rs`     | the character devices under `/dev/rngd` and their open, release, mmap |
| transfer | `guest/src/transfer.rs` | `guest/src/kmod/transfer.rs` | DMA channels, descriptors, interrupts and completion                  |
| manage   | `guest/src/manage.rs`   | `guest/src/kmod/manage.rs`   | `pe_occupancy`, `device_state`, the holder table and release on exit  |

`guest/src/lib.rs` carries what the streams share: the kernel-boundary
encodings, the page geometry `wasm-direct-core` supplies and the `Unserved`
answer, so every path of the freestanding half ends in a value.

The kernel half carries its own transport modules.

| Module           | What it owns                                                                  |
| ---------------- | ----------------------------------------------------------------------------- |
| `admin.rs`       | the per-function BAR0 management queue the management and channel nodes share |
| `capture.rs`     | the recording of one function's host transfers and PE requests                |
| `native_boot.rs` | PE SRAM placement and register boot for authored images                       |
| `p2pmem.rs`      | the BAR4 peer memory provider and the two P2PMEM ioctls                       |
| `pe.rs`          | PE firmware placement, host completion queues and the ID 1/102/103 lifecycle  |
| `peer.rs`        | peer BAR mappings of the dmar group and PE DMA tasks                          |
| `peer_pdma.rs`   | PE-triggered linear DMA across completion polls                               |
| `record.rs`      | the device record the compiler, the runtime and polylogy read                 |
| `table.rs`       | per-function tables sized by the functions that bind                          |
| `bar_dmabuf.c`   | the BAR4 HBM DMA-BUF export                                                   |
| `pdma_user.c`    | the pinned userspace PDMA region and its PCI DMA segments                     |

## Device interface

- The BAR4 node takes `NPU_BAR_EXPORT_DMABUF` (`_IOWR('N', 1, packed
  20-byte region)`) and exports an aligned HBM span at or above the 256 MiB
  BAR4 offset. The exported fd serves uncached shared mmap and DMA-BUF
  attachment through a one-entry PCI DMA scatterlist, and the module pins the
  PCI function until the last fd closes. `NPU_BAR_GET_INFO` reports the BAR
  physical start and byte size.
- The remote PDMA channel takes `_IOWR('R', 1, unsigned long)` ATS control,
  remote `read_iter` and `write_iter`, and remote scatter opcode 0. Remote
  iovec bases are peer DMA IOVAs, file positions address local HBM, and the
  driver confines peer IOVAs to the active DMAR BAR4 maps and programs
  translated PCIe TLP type 5 while ATS stands enabled.
- Local io_uring opcodes 0 and 1 run a transfer of at most 1 MiB start to
  end on the submitting thread, stripe a transfer of 16 MiB or more across
  up to four free channels, and keep a pinned region of 4 MiB or more for
  the process's next request over the same range; a protection change on
  the range keeps the region, every other range event retires it.
- Local io_uring opcodes 3 and 4 move spans through PLDA between HBM and a
  DMA-BUF the driver attaches to the PCI function and maps in the transfer
  direction. The same opcodes complete on an `IORING_SETUP_IOPOLL` ring: the
  transfer runs on io-wq and `uring_cmd_iopoll` publishes the CQE.
- The peer-memory node registers BAR4 as a P2PDMA provider and maps the
  allocated BAR4 frames with uncached PCI page attributes; `GET_DISTANCE`
  answers the PCI distance of a named function.
- The PE node takes opcode-1 `io_uring_cmd` requests and opcode-0x80 PE PDMA,
  and the PE capability ioctl advertises the io_uring command path.

## Commands

| Command      | What it does                                                      |
| ------------ | ----------------------------------------------------------------- |
| `toolchain`  | unpacks the kernel compiler and builds the private objtree mirror |
| `shim`       | builds the freestanding archive and folds it into one object      |
| `module`     | writes the kbuild inputs and builds `furiosa_rngd.ko`             |
| `build`      | runs the three above; the default run                             |
| `vm`         | boots a QEMU guest and loads the module there                     |
| `experiment` | measures one goal's arm against the official arm on the NPU node  |
| `discover`   | lists a class's functions as polylogy surveys them (`--node`)     |
| `inspect`    | prints the CBOR records of an FXB's EDF members as a path tree    |
| `plan`       | reports each stage's command schedules from gateway logs          |

```sh
cargo run -p wasm-direct-example-furiosa-npu-driver-rngd
```

Every generated artifact lands under `--work-dir`, including the kbuild
`Makefile` and the module sources kbuild compiles. `--jobs` sets the parallel
jobs of every cargo build.

`vm` runs QEMU TCG by default. `vm --vfio-pci DDDD:BB:SS.F` passes an RNGD
function vfio-pci holds into a KVM guest with an emulated IOMMU.
`--guest-command` adds one command the guest runs after the module load,
`--guest-file HOST[:GUEST]` carries one file or directory into the
initramfs, `--module-parameter NAME=VALUE` extends the `insmod` line and
`--guest-memory-mib` sets the guest RAM. The module parameter `functions=N`
creates N management devices with an empty function behind each, which
serves the management surface to a guest with zero RNGD cards.

## Experiment

`experiment` serves the same streamed `/v1/completions` requests through the
arm a goal names and through the official arm on the same leased cards in
alternating ABBA blocks (`--blocks`), and compares the times, the throughput,
the token ids and the IEEE-754 bits of each step's log-probability.

| Goal | Arm          | Serve                                                                   |
| ---- | ------------ | ----------------------------------------------------------------------- |
| 1    | `own-driver` | the official serve and artifact over the own module                     |
| 2    | `polytime`   | `wasm-direct gateway` serving the guest's device stages, own module     |
| 3    | `gateway`    | `wasm-direct gateway` serving the PolyASM guest (`--guest`), own module |

Goal 2 runs its official arm on the own module too, with `pe_trace=1`:
the module logs every PE request's nanoseconds, so each official EDF task
stands timed. The `polytime` arm runs with `--polytime-resident-timing`, and
its stage compiles carry one PE profile slot per stage. Per shape the run
reads `pe_trace` and `pe_profile`, names each slot by the stage the gateway
log gives it, and the comparison holds each stage's calls and mean PE time
beside the official PE requests per opcode and the per-request PE time
ratio.

The official artifact is the model directory's `artifact.json`, or its
newest FXB built for the serve release of `--sdk` (`--fxb` names another);
the FXB's chip count comes from `binary_shape` in its first EDF and its
parallel layout from its manifest. `--available` names the card numbers the
run takes, in the PCI order polylogy surveys, and `--npus` the count it
leases, the artifact's chip count by default.

| Option               | Meaning                                                   |
| -------------------- | --------------------------------------------------------- |
| `--endpoint`         | `completions`, `embeddings` or `score`                    |
| `--prompt-length`    | prompt lengths in tokens, a window of ids per request     |
| `--max-tokens`       | tokens each request generates                             |
| `--concurrency`      | requests in flight; above one it also yields throughput   |
| `--requests`         | measured requests per shape, concurrency and block        |
| `--warmup`           | requests per worker and shape whose numbers stay out      |
| `--blocks`           | blocks per run, the two arms in ABBA order                |
| `--warmup-blocks`    | blocks of both arms in turn, the arm under study first    |
| `--remote`           | the node directory each run's files land in (`/data`)     |
| `--polylogy`         | the polylogy runtime and control image on the node        |
| `--vm-memory`        | VM GiB; the model directory and guest bytes plus a base   |
| `--vm-cpus`          | VM processors; the cards' even share of their NUMA node   |
| `--block-probe`      | a shell probe beside each block's requests (`SERVER_PID`) |
| `--hold`             | serves the arm under study and holds it on a port         |
| `--own-parameter`    | a goal-1 own module parameter, such as `pe_idle=1`        |
| `--vocabulary-cache` | the Harmony vocabulary the vendor serve reads             |

A completion answers its token ids and each step's log-probability bits; an
embedding answers the bits of its vector, a score the bits of its value
(`text_1` the first 16 words of the prompt, `text_2` the whole prompt, one
word per id). Throughput counts tokens for completions and requests for the
other two.

Every block restarts the serve, so each block's level is one sample. The
comparison per shape and concurrency is the ratio of the arms' block
geometric means with its 95% interval (Welch t on their logarithms) for the
end-to-end, first-token and inter-token times and the block throughput,
with the requests' own interval beside it (Welch t on the request
logarithms, each mean's variance at least its Bartlett lag-5 estimate).
`parity` reads true when every block end-to-end interval at concurrency one
and every throughput interval reads equal or better.

The local role builds the modules, the gateway and the runner and starts the
node role over ssh. The node role takes the node's hardware lock (its holder
line names the runner process, and a lock whose runner process has ended
passes to the next run), leases the
cards through polylogy in VFIO mode and starts the VM of the lease through
polylogy. The guest role runs inside that VM: per block it resets the cards
and loads the arm's module through polylogy, starts the arm's server, sends
the warm-up and measured requests and stops it, then writes
`control/results.json`.

`--hold PORT` serves the arm under study in one block and holds it serving
in place of the measured requests: the VM forwards the node's
`127.0.0.1:PORT` to the server and the runner's ssh session forwards this
machine's `PORT` to the node, so a client such as the Python LLM examples
reaches a goal-3 gateway at `http://127.0.0.1:PORT`. The hold ends when
`control/release` appears in the node's run directory or the VM's time
(`--vm-seconds`) ends.

## Offline subcommands

`discover` asks polylogy on `--node` (this machine by default) for its
classes and surveys `--class`: one event per function with its survey row.
`inspect <archive>` reports every `.edf` member (or `--entry`) to `--depth`:
maps by key, the first five array elements, byte strings as their size and
payload offset. `plan <log>...` reads gateway logs, such as the server logs
an experiment keeps for its goal-2 and goal-3 blocks, and reports per stage
the clusters and the steps, batches, commands, cells, run-time fields and
text bytes of their command schedules; a goal-2 run's results carry the same
counts per block under `stages.schedules`.

## Toolchain inputs

The kernel headers package carries a `rust` symbolic link into a directory
`linux-lib-rust-<release>` unpacks elsewhere, so `toolchain` builds a private
mirror whose `rust` entry points at the unpacked tree. The kernel objects
carry Ubuntu's `rustc 1.91.1` in `CONFIG_RUSTC_VERSION_TEXT`, and
`toolchain` unpacks that compiler under the work directory.
