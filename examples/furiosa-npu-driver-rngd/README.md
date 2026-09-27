# FuriosaAI RNGD driver

An RNGD Linux kernel driver built on `wasm-direct-core`, and a QEMU runner
that builds and boots it. The TCG VM workflow exercises module load, PCI
registration, synthetic character devices and teardown. The isolated
9e:00.0 KVM/VFIO workflow exercised management commands, installed
`furiosa-smi info` and `ps`, corrected hwmon power, local PDMA readback,
a PE firmware upload and a PE-backed PolyASM marker whose 32-byte FP32
result matched exactly.
Its host wrapper restored the original PCI driver after the VM exited.
Multi-card peer DMA has a separate acceptance gate in
[the validation guide](VALIDATION.md). The earlier
e4:00.0 timeout and recovery are documented in
[the reconstruction record](REVERSE_ENGINEERING.md).

## Four-card GPT-OSS serving

`tools/run-custom-gpt-oss-vm.sh` assigns four RNGD PCI functions to one
Linux KVM guest, loads this module, and starts FuriosaAI's published
GPT-OSS-120B TP32 FXB through the installed SDK. The VM stages a 1 GiB
four-channel DMA readback before server startup and records three streaming
HTTP POST responses with cURL. The script restores each host PCI binding at
VM exit.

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

`OFFICIAL_VM_MODEL_DISK_READY`, `OFFICIAL_VM_DRIVER_READY`,
`PDMA_URING_EXACT=1`, `PDMA_URING_RESTORED=1`, and
`CUSTOM_DRIVER_HTTP_POST_OK` give each stage's output directly in
`/mnt/build/custom-gpt-oss-vm/serve.log`.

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
completion queues, ID 1/102/103 lifecycle and synchronous PE IPC. Its
opcode-1 `io_uring_cmd` and opcode-0x80 PE PDMA paths compile and await
hardware acceptance. The PE capability ioctl advertises the implemented
io_uring command path. `guest/src/kmod/peer.rs` maps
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
