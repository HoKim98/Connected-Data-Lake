# RNGD driver validation

## Current execution matrix

| Environment | Observed output | Raw artifact |
| --- | --- | --- |
| Local Linux TCG VM, mutex module | Module loaded; `/dev/rngd/npu0mgmt` opened and closed through the mutex gate; `MUTEX_GATE_OPEN_OK`, `rc=0`, and module unload appeared | `/mnt/build/polytime-npu-work/driver-agent-mutex-open-tcg-20260924.log` |
| 9e KVM/VFIO, direct driver | Installed `furiosa-smi info` and `furiosa-smi ps` returned success; 128 MiB ioctl DMA and 1 GiB four-channel `io_uring` DMA restored their original HBM bytes; `io_uring` throughput 830.810 MiB/s | `/tmp/furiosa-rngd-driver-agent-vm-20260924/work/guest/boot.log` |
| Four-card KVM/VFIO, 9p model path | Four installed SMI rows; 1 GiB exact DMA and restoration at 1,479.761 MiB/s; official 2026.3.0 TP32 FXB model process entered checkpoint serving | `/mnt/build/custom-gpt-oss-vm/serve-9p-20260924.log` |
| Four-card KVM/VFIO, ext4 model path | Read-only `/dev/vda` mounted over the 65 GiB model; 1 GiB exact DMA and restoration at 1,565.567 MiB/s; official server read 42.6 GB within 2.5 minutes | `/mnt/build/custom-gpt-oss-vm/serve-ext4-spin-20260924.log` |
| Four-card KVM/VFIO, mutex module | Installed `furiosa-smi ps` displayed the model process on all four cards; 1 GiB exact DMA and restoration at 1,564.415 MiB/s; local opcode-1 completion reached 1.13 GB on card 3 by guest second 563 | `/mnt/build/custom-gpt-oss-vm/serve-ext4-mutex-20260924.log` |
| Local Linux TCG VM, timed-poll module | Module loaded, printed `FAST_POLL_MODULE_OPEN`, completed command `rc=0`, and unloaded | `/mnt/build/polytime-npu-work/driver-agent-fastpoll-tcg-20260924.log` |
| e3 KVM/VFIO, timed-poll module | Installed SMI info, full and ps returned success; 1 GiB four-channel `io_uring` DMA completed in 1.016868 seconds at 1,007.013 MiB/s with exact restoration; e3 host binding returned to `furiosa_rngd` | `/tmp/furiosa-rngd-driver-agent-fastpoll-vm-20260924/boot-fastpoll-20260924.log` |
| e3 KVM/VFIO, asynchronous PE module | Published Qwen FXB served one initial and three shared-loop HTTP 200 completions, each with 14 prompt and one completion token; installed `furiosa-smi info` returned the e3 card row; e3 host binding returned to `furiosa_rngd` | [`evidence/qwen-own`](evidence/qwen-own), module SHA-256 `8fd3e1ea0317a9796509532718a07cf6c09b76b9d360238e485e53a6e15e43ff` |
| 9d KVM/VFIO, vendor-source PLDA patch and PE retirement preflight | Management ID 103 returned status zero for masks `0x0f` and `0xf0`; the 2026.3.1 vendor-source module served the same Qwen request with HTTP 200, 14 prompt tokens, one completion token and content `Hello` | [`evidence/qwen-own/official-source-patch-response.json`](evidence/qwen-own/official-source-patch-response.json), module SHA-256 `0d2ed5fbd0cd61abe78d235d6ebb7d6f69a3b939ab582faf5d25b9f471dca8da` |
| 9d KVM/VFIO, unmodified 2026.3.1 module and PE retirement preflight | Management ID 103 returned status zero for both PE masks; Qwen model loading emitted DMA channel-2 status `0x0`, control `0x30023a9`, and PE error `-5`; host 9d binding returned to `furiosa_rngd` | [`evidence/qwen-official-original/serve.log`](evidence/qwen-official-original/serve.log), module SHA-256 `bfbc44a1b0046412ee5b2ef8408804ca240a0ea20103ecfbcc18200f606eb8c4` |

The four-card controller restored PCI functions 9d, 9e, e3 and e4 to the
host `furiosa_rngd` driver with `(null)` overrides after each completed VM.
The mutex module used by the four-card VM has SHA-256
`a14a0f7f3a07eff369b893d38e8cbf044dbdb47aa9564a539271c8becedf9f0b`.
That guest's installed `furiosa-smi ps` displayed official
`furiosa-llm` PID 277 across all eight PE cores on 9d, 9e, e3 and e4. Its
captured output is
`/mnt/build/polytime-npu-work/driver-agent-mutex-smi-ps-20260924.txt`,
SHA-256 `4f9133f923de04a467a02f04813115accdd16786d10a2d458091e4a8eafcaa9b`.
The e3 Qwen VM wrote its three HTTP response bodies and the shared cURL CSV
to [`evidence/qwen-own`](evidence/qwen-own). The exact SMI commands and their
outputs from the earlier e3 VM appear in [`evidence/smi-e3`](evidence/smi-e3):
`info`, `info --format full` and `ps` each returned `rc=0` in that guest.
The own-driver DMA and HTTP numbers with their raw-log digests appear in
[`bench.csv`](bench.csv). The current timed-poll module has SHA-256
`900500fb79eb5b7aad5a176ca8a1a1763d72f73c550d26911c48c367fa1b5d79`;
its four-card initramfs has SHA-256
`b406feb410eca156f8d9ecccb97dd8a8fab062799a1864d847dd03accc1b3a67`.

## Evidence chain

The driver has two linked parts. `guest/src/transfer.rs` produces descriptor,
ring, vector and register values through the C ABI. `guest/src/kmod/identity.rs`
matches PCI functions and owns their lifetime. Its probe installs the
`guest/src/kmod/transfer.rs` bridge at a fixed address before registering DMA
interrupt handlers. Removal frees handlers, vectors and BAR mappings in that
order. `runner/src/vm.rs` loads the module only in a Linux VM.

| Contract | Source and validation |
| --- | --- |
| RNGD PCI identity `1ed2:0001` | [FuriosaAI prerequisites](https://developer.furiosa.ai/latest/en/get_started/prerequisites.html) publishes the `lspci -nn` example. `--vfio-pci` checks both words in host sysfs. |
| BAR mapping | [Linux PCI API](https://docs.kernel.org/7.0/driver-api/pci/pci.html) defines `pci_iomap` and `pci_iounmap`; the driver checks BAR length before mapping. |
| MSI-X allocation and lifetime | [Linux PCI MSI guide](https://docs.kernel.org/PCI/msi-howto.html) defines fixed vector requests and `pci_free_irq_vectors`; [Linux IRQ API](https://docs.kernel.org/core-api/genericirq.html) defines handler registration and freeing. |
| QEMU assignment | [QEMU VFIO documentation](https://www.qemu.org/docs/master/devel/vfio-iommufd.html) uses `-device vfio-pci,host=DDDD:BB:SS.F`. The runner supplies this option only after confirming `vfio-pci` owns an RNGD function. |

The numeric bridge offsets and vector partition in the freestanding half
currently derive from the local RNGD contract in `guest/src/transfer.rs`.
Hardware readback and interrupt completion in a VM are the acceptance gate for
those values. The code installs the eight DMA vector handlers; processing
element and management interrupt service remains a separate gate. Instruction
set coverage and model execution are measured by the wider NPU acceptance
workflow.

## Local build receipt

The 9e PE marker build for kernel `7.0.0-30-generic` produced
`furiosa_rngd.ko` with SHA-256
`eb94ac0f71ced626f40ff3aac51a534e17f780dc819e4639a4eba96eb0856284`.
Its `.modinfo` `sources` stamp is
`7e32558b3e2c56526fa9ba8b725ea8152d32354ef5324d1563e5eb9759b5d4ad`.
The independent VM probe has SHA-256
`1290397ecae10ac2a310604b5bf16f0331b0f3b6ace579b389578d0f167a4137`.
The VM runner has SHA-256
`6a0afc880b3efe78bcee3566b7d173ffadce603c7f43e97bd17b55b9973adbc5`.
The exclusive VFIO wrapper has SHA-256
`d779d1caabf3e0e14121afcc7c1bb720f6cf6dc4bf3bf8290cb1a8f7731b88b2`;
its power guest command checks `rngd0/power1_average` in microwatts and
records `HWMON_POWER_UW`. With `RNGD_DRIVER_MARKER=1`, it verifies the six
pinned PolyASM, firmware and input artifacts before assigning VFIO, then
runs `wasm-direct run --machine rngd --machine-npu-chip 0` inside the same
Linux VM and compares all 32 FP32 output bytes. The runner's
`--guest-memory-mib 8192` supplies RAM for this 208 MiB initramfs and its
158 MiB executable.
`cargo test` passed 130 guest and runner checks; the exact results are in
`/mnt/build/polytime-npu-work/driver-agent-tests-atu-recovery.log`. The module
build and source verification passed in `driver-agent-build-atu-recovery.log`
and `driver-agent-verify-atu-recovery.log`. A TCG Linux VM loaded this exact
module, created `/dev/rngd/npu0mgmt` and the management device's `dev`
sysfs file, returned `rc=0` for those checks, and unloaded the module.
Its transcript is `driver-agent-vm-tcg-atu-recovery.log`.
These receipts cover local ABI, build and module lifetime. The separate
KVM/VFIO run is the hardware acceptance for SMI, DMA and PE behavior.

The management queue, sysfs identity fields and three management ioctls are
implemented in `guest/src/kmod/admin.rs`, `manage.rs` and `node.rs`. Local PDMA
ioctls 2, 3 and 4 use coherent buffers, descriptor generation and bounded
completion polling. [REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md) records
the reference files, hashes, derived layouts and validation boundary.

The PE transport in `guest/src/kmod/pe.rs` records uploaded firmware
metadata, allocates a coherent host CQ, runs management ID 1/102/103 and
serves synchronous PE IPC through `write_iter` and opcode-1 `io_uring_cmd`.
The opcode-0x80 task path uses `guest/src/kmod/peer.rs` to validate the dmar
group and copy local HBM to a mapped peer BAR through PLDA. PE capability
ioctl 0 reports `NPU_PE_CAPS_URING_CMD` bit 1 for the implemented opcode-1
path. The PE open, firmware staging, opcode-1 IPC and native PolyASM output
passed the 9e KVM/VFIO marker gate below. Multi-card peer mapping and
opcode-0x80 remote DMA have a separate hardware gate.

## Reproducible workflow

Run these commands from the repository root. Every generated artifact lands
under the work directory.

```sh
cargo test -p wasm-direct-example-furiosa-npu-driver-rngd-guest -p wasm-direct-example-furiosa-npu-driver-rngd
cargo run -p wasm-direct-example-furiosa-npu-driver-rngd -- build
cargo run -p wasm-direct-example-furiosa-npu-driver-rngd -- \
  --module-parameter functions=1 \
  --guest-command 'test -d /sys/bus/pci/drivers/furiosa_rngd && test -e /dev/rngd/npu0mgmt' \
  vm
cargo run -p wasm-direct-example-furiosa-npu-driver-rngd -- report
```

The TCG VM proves module load, class and node publication, command execution
and unload. The successful run writes `guest/module.receipt`; `report` checks
its token and module SHA-256 against the current module bytes before assigning
`loads in the guest` or `works in the guest`.

A hardware-bound run uses the isolated host wrapper
`tools/vfio-vm-once.sh`. It takes the full PCI BDF, singleton IOMMU group,
matching host NPU number, and SHA-256 digests of the runner, module and VM
probe. Place those three artifacts under
`/tmp/furiosa-rngd-driver-agent-vm` on the VM host, copy the wrapper there,
and run it as root:

```sh
bash vfio-vm-once.sh 0000:4e:00.0 GROUP HOST_NPU RUNNER_SHA MODULE_SHA PROBE_SHA
RNGD_DRIVER_MARKER=1 bash vfio-vm-once.sh 0000:4e:00.0 GROUP HOST_NPU RUNNER_SHA MODULE_SHA PROBE_SHA
```

The wrapper checks the original `furiosa_rngd` binding, the management
device's busname, exclusive IOMMU group, artifact digests and active node
users before switching that single function to `vfio-pci`. It takes a
per-card lock and restores the original driver on exit. The runner validates
PCI identity and guest binding, boots KVM, and executes the independent
probe plus `furiosa-smi info`, `info --format full` and `ps`. The two `info`
commands must each render an `rngd` device row. A failed restore prints
`HOST_DRIVER_RESTORE_FAILED` and keeps the card out of further VM trials
until its host state is understood. The exit trap also checks that the VFIO
IOMMU group has no remaining QEMU user; a live user produces
`HOST_VFIO_GROUP_BUSY` and keeps the function on VFIO until the VM exits.

Build the isolated VM probe from source:

```sh
cc -O2 -static -Wall -Wextra -Werror \
  -o /mnt/build/polytime-npu-work/rngd-vm-probe \
  examples/furiosa-npu-driver-rngd/tools/rngd-vm-probe.c
```

Pass that binary as `--guest-file
/mnt/build/polytime-npu-work/rngd-vm-probe:/bin/rngd-vm-probe` and run
`--guest-command /bin/rngd-vm-probe` in the same VFIO VM as `furiosa-smi
info` and `furiosa-smi ps`. The probe reads every SMI identity dependency,
tests management ioctls 2 and 4, then writes, reads and restores 4 KiB in
the guest card's HBM. It exercises dmar ioctls 5 and 6 with a one-card local
group. It also uploads 64 bytes through the PE firmware ioctl,
reads them back and restores the previous bytes. Success prints
`SMI_FIELDS=1`, `ADMIN_IOCTL=1`, `DMAR_GROUP_IOCTL=1`, `DMA_ROUNDTRIP=1` and
`FIRMWARE_UPLOAD_IOCTL=1`. The card is reserved exclusively before this
mutating VM test, and the host wrapper restores the original PCI driver after
the VM shuts down. The probe runs inside the VM. The wrapper's final guest
command runs `rngd-vm-probe --diagnose`, which maps BAR0 read-only and prints
the SQ/CQ head and tail plus hardware-error word in the same trial, including
after an earlier test failure.

The isolated 9e:00.0 KVM/VFIO run used module SHA
`7513340a371be8b7e0b6c559a18cbc6dc1739390bd32a6a90a4deef7cafebe9c` and
bound and unloaded the module. The independent probe printed
`SMI_FIELDS=1`, `ADMIN_IOCTL=1`, `DMAR_GROUP_IOCTL=1`,
`DMA_ROUNDTRIP=1`, and `FIRMWARE_UPLOAD_IOCTL=1` with command return zero.
The existing `furiosa-smi ps` returned zero. `furiosa-smi info` and
`info --format full` printed `couldn't read device bdf` and zero device rows,
so the wrapper returned one. The final read-only BAR0 snapshot reported
`SQ_HEAD=12 SQ_TAIL=12 CQ_HEAD=25 CQ_TAIL=25 HW_ERROR=0`. The exit trap
printed `HOST_DRIVER_RESTORED 0000:9e:00.0`; a separate host check found
`furiosa_rngd`, `(null)` `driver_override`, no QEMU process, and all four
rows in host `furiosa-smi info`. Transcript:
`/mnt/build/polytime-npu-work/driver-agent-vm-9e-peer-lifetime.log`.
This result establishes the listed ioctl and DMA behavior on real RNGD
hardware in a VM.
A second 9e VM with the same module and guest `strace -yy` reproduced the
CLI failure while recording three successful `busname` opens and a successful
read of `0000:01:00.0\n`. The CLI also attempted the management device's `dev`
path; the earlier module had published the sysfs device with device number
zero and its character node in a separate class. The rebuilt module now
publishes one device with both the attributes and the character-device
number, matching the vendor's `cdev_device_add` layout. Trace transcript:
`/mnt/build/polytime-npu-work/driver-agent-vm-9e-smi-trace.log`.

The corrected class/device-number module SHA
`d5305ff6586cc76ec6d99190485cc1ab63eaae1874bdfe7a787582494e630a45`
passed all eight guest commands in one 9e KVM/VFIO run. The management
device's `dev` attribute reported `240:16`; the independent probe again
passed every listed ioctl and DMA marker. Existing `furiosa-smi info` and
`info --format full` each printed one `rngd npu0` row with BDF
`0000:01:00.0`, serial `RNG26300100389Q`, firmware
`2026.2.2, c96cc0d`, and a 2000 MHz core clock. `furiosa-smi ps` returned
zero. The module unloaded; the wrapper printed `HOST_DRIVER_RESTORED
0000:9e:00.0`. A separate host read confirmed official `furiosa_rngd`,
`(null)` override, no QEMU, and four populated SMI rows. Transcript:
`/mnt/build/polytime-npu-work/driver-agent-vm-9e-smi-layout.log`.
The guest row showed `0.04 W` against about `39 W` on the host. Vendor
`npu_mgmt_hwmon.c:186-193` multiplies both raw power words by 1000 before
publishing microwatts. The latest local module applies that conversion and
passes a 39 W unit check. It also serializes PE ATU programming against open
PE nodes and handles one observed firmware `-16` by sending ID 103 followed
by one ATU retry. The exact module SHA
`eb94ac0f71ced626f40ff3aac51a534e17f780dc819e4639a4eba96eb0856284`
passed all nine guest commands in the next isolated 9e KVM/VFIO trial.
The installed `furiosa-smi info` and full format each rendered `38.00 W`;
the independent hwmon read printed `HWMON_POWER_UW=38000000`. Management
`dev=240:16`, serial, UUID, BDF, firmware, admin ioctl, local dmar ioctl,
4 KiB DMA roundtrip, 64-byte PE firmware upload, `furiosa-smi ps`, and the
read-only queue snapshot all returned zero. The snapshot reported
`SQ_HEAD=13 SQ_TAIL=13 CQ_HEAD=23 CQ_TAIL=23 HW_ERROR=0`.
The wrapper printed `HOST_DRIVER_RESTORED 0000:9e:00.0`. A separate host
read found original `furiosa_rngd`, override `(null)`, singleton IOMMU group
136, no QEMU, and all four official SMI rows. Transcript:
`/mnt/build/polytime-npu-work/driver-agent-vm-9e-power-atu.log`.
The first combined marker trial used the runner's archive-derived 1618 MiB
RAM size. It staged the 208 MiB initramfs and left 182 MiB available at
kernel boot; the ELF loader failed to open `libfuriosa_smi.so` and the
`wasm-direct` process exited with signal 11. The CPIO member was a regular
file with the exact released library SHA. The same archive in a PCI-free
2 GiB TCG VM loaded SMI and reached `wasm-direct` session discovery. The
new runner's 8 GiB TCG VM executed `furiosa-smi ps` and
`wasm-direct --help`, both with return zero. Its transcript is
`/mnt/build/polytime-npu-work/driver-agent-marker-tcg-8g.log`.

The 8 GiB 9e KVM/VFIO combined trial passed all 11 guest commands with the
same module SHA `eb94ac0f71ced626f40ff3aac51a534e17f780dc819e4639a4eba96eb0856284`.
The independent probe passed admin/dmar ioctls, 4 KiB DMA readback and PE
firmware upload. Both installed SMI formats displayed `38.00 W` and hwmon
read `38000000` µW. `wasm-direct run --machine rngd --machine-record 7810
--machine-npu-chip 0` opened and initialized the PE through this module,
executed the PolyASM marker and printed `CUSTOM_DRIVER_MARKER_EXACT=1` after
an exact 32-byte FP32 comparison. The final BAR0 snapshot was idle:
`SQ_HEAD=20 SQ_TAIL=20 CQ_HEAD=18 CQ_TAIL=18 HW_ERROR=0`. The module
unloaded and the wrapper printed `HOST_DRIVER_RESTORED 0000:9e:00.0`.
Separate host reads confirmed original `furiosa_rngd`, override `(null)`,
IOMMU group 136, no QEMU and all four official SMI rows. Transcript:
`/mnt/build/polytime-npu-work/driver-agent-vm-9e-marker-7810-8g.log`.
Multi-card peer DMA retains a separate hardware gate.

## Four-card official model VM

`tools/run-custom-gpt-oss-vm.sh` boots Linux `7.0.0-30-generic` with the
independent module and four VFIO RNGD functions. It stages the four matching
9p modules, mounts the isolated host root read-only, then serves the official
`furiosa-ai/gpt-oss-120b` checkpoint through the prebuilt 2026.3.0 TP32 FXB
and SDK. The guest requests 104 GiB RAM. The wrapper validates four original
host bindings, singleton IOMMU groups, no active host RNGD users, artifact
SHA-256 and the matching module `vermagic` before assignment. Four per-card
locks and the exit trap restore `furiosa_rngd` after QEMU exits; a live VFIO
group user prevents premature unbind.

The PCI-free KVM smoke printed `OFFICIAL_VM_SMOKE_PASSED` and
`OFFICIAL_VM_HARMONY_CACHE_READY`. The 16 GiB four-card `driver` gate printed
`CUSTOM_DRIVER_FOUR_CARDS_BOUND`, four installed `furiosa-smi info` rows,
`OFFICIAL_VM_DRIVER_READY`, and a normal guest shutdown. The wrapper printed
`HOST_DRIVER_RESTORED` for 9d, 9e, e3 and e4. Its guest transcript is
`/mnt/build/polytime-npu-work/driver-agent-4card-driver-admin-gate-guest.log`.
The module SHA-256 is
`e65040b8583b5f558f97388e9b48a4f899e29b71722625b3138d37abe57c3106`,
and the initramfs SHA-256 is
`4abdc78d503978e4f71f6b9d17bb9090b0f2a5fd1efe864f25f1926f001c152f`.
The earlier four-card attempts exposed and corrected two source-contract
errors: power-sense bit 2 is nonfatal at vendor probe, and admin's vendor
`npu_hw_is_err` reads a software error counter rather than the raw hardware
word. [REVERSE_ENGINEERING.md](REVERSE_ENGINEERING.md) records the source lines
and observed values.

The `serve` mode first checks four SMI rows. During serving it captures
`furiosa-smi ps` and sends three independent streaming HTTP POST requests
with cURL. It accepts the run only when all three return successful event
streams, the guest stops and all four host drivers restore. The stable
2026.3.0 FXB is selected by `OFFICIAL_RELEASE=stable` in the installed
`prepare-official-gpt-oss-120b.sh`; this path uses the prebuilt bundle and
does not invoke Weaver.

The first 104 GiB stable FXB VM reached the official 32-PE engine and
uploaded a 298,501-byte signed bootloader to both four-PE groups on every
card. Its first engine failure was a DMAR group ioctl on each card:
`_IOC(_IOC_READ|_IOC_WRITE,0x4e,0x5,0xc8)` returned `EINVAL` before PE
open. The installed C UAPI's flexible header encodes size 8, whereas the
2026.3.0 SDK encodes a 200-byte descriptor capacity. The old exact-size
check rejected the latter before dispatch. The corrected request gate
accepts both observed forms and retains a seven-remote bound. The guest log
is `/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-diagnostic-guest.log`
with SHA-256 `ef8d356d7167c4c9e57b3e0c09a9fd72e0393d3ce5256fe79279c5eee0f9fa6a`;
the 90 host-visible trace files and their hash manifest are in
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-diagnostic-trace/`.
The VM powered down and all four host PCI functions returned to
`furiosa_rngd` with null overrides. The module used in that diagnostic
had SHA-256 `dc1591693c82f0d08476c6f4de68367c8a62cb504d21c7e4915a2ab1cfca25af`.

The second 104 GiB VM admitted the 200-byte SDK DMAR request, established
four-member peer groups on each card with management ID 5, then returned
`EBUSY` on each card's second SET_GROUP while the first PE group was open.
The vendor reuses an existing `p2p_map2[vid]` mapping in this case
(`npu_dmar_ncdev.c:260-270`). The revised peer path returns the existing
BAR4 IOVA and size when ATS, local file ID and every remote `(npu_id,
file_id)` exactly match the active group. A changed group still requires a
quiescent PE state before replacement. The second VM guest log SHA-256 is
`04e627f2e6f628f7f35b0a9b14c0f4ba73a02c672cbfb9eb102e9274732657f5`
at `/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-200-guest.log`;
the host-visible trace hash manifest is in the adjacent
`driver-agent-4card-stable-serve-dmar-200-trace/` directory. It powered down
and restored all four host driver bindings. The module SHA-256 was
`3940ef348968cf666881f062a678b0fe6f1673c3c55cff3634d6f0518ab44d4d`.

The third 104 GiB VM reused the same four-card DMAR topology for its second
SET_GROUP on every card. It then returned `EBUSY` for management ioctl
`N/3` (PE ATU) on the second, disjoint `pe4-7` group. The earlier
function-wide PE gate caused this; vendor `npu_mgmt_ncdev.c:214-228,258-297`
sends a PE mask in ID 0 and records ATU state only on selected PEs. The
corrected gate holds the PE lock and checks occupancy against the requested
mask. The third VM guest log is
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-reuse-guest.log`
with SHA-256 `7694b75563c215766d89109b76903ccb42df6be27d3192c7e64a08f99cfcedd9`;
its trace hash manifest is in the adjacent
`driver-agent-4card-stable-serve-dmar-reuse-trace/` directory. The four host
PCI functions returned to the original driver after VM shutdown. The module
SHA-256 was `b5425fe8b0b811be660f94552437af14d3bf3dbe411692915638cfa8fb913d34`.

The fourth 104 GiB VM passed both four-card DMAR SET_GROUP calls, PE ATU
ioctls for both disjoint groups, all eight PE opens and GET_CAPS calls, and
entered the official TP32 DP group loader. The engine then returned
`loading EDF edfs/first_tokenwise_tw4.edf`. Its trace shows eight successful
96-byte PE `mmap` calls and eight successful `io_uring_setup`/`enter`
submissions, with no failed `/dev/rngd` ioctl. The PE io_uring completion
result was not visible in that syscall trace. Guest log:
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-atu-mask-guest.log`,
SHA-256 `01c91c2bc6ff8ad994d4c26e1047b5b41d1e51946b7f320fb37835d6c5335f1b`;
trace hash manifest in adjacent
`driver-agent-4card-stable-serve-atu-mask-trace/`, SHA-256
`36d35b322f41f23424af355989ba2c23a1d90c3d40b03c08adad31096924db96`.
The module SHA-256 was
`3154fc7d06212efe22c03c38485c3cbc1f0cac1ec32d619f15f9314918bb5405`.
After shutdown, 9d, 9e, e3 and e4 each returned to the original host
`furiosa_rngd` binding with null override and no QEMU owner.

The fifth 104 GiB VM added PE opcode-1 diagnostics without changing the
firmware exchange. All eight PE group `io_uring` submissions carried 222-byte
inputs and buffers; all eight completed with four firmware words (32 bytes),
first word zero, and a zero kernel completion result. The official engine
entered the eight-group TP32 DP loader and reported
`loading EDF edfs/last_tokenwise_moe_with_lm_head_tw4.edf`. The observed
failure is after the first PE IPC completions; this log records only the
first response word, so it does not establish the meaning of the remaining
three words or the EDF failure's internal cause. Server readiness and HTTP
POST were not reached. Guest log:
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-ipc-diagnostic-guest.log`,
SHA-256 `6391eda7434f6e22d8985856926568be702dfa28604a880cdccf0d35c2ba1244`.
The adjacent `driver-agent-4card-stable-serve-ipc-diagnostic-trace/SHA256SUMS`
manifest has SHA-256
`544de604dcae0fd97a06b68f20448f4f8786bb2bdf46bc5f320a547c7c33c241`.
Module SHA-256:
`0e30f2700918843a17edbbb86d064839c7496c2c664d67ee1c99820186331318`.
After shutdown, 9d, 9e, e3 and e4 were each rebound to the original host
`furiosa_rngd`, with null overrides and no QEMU process.

### PDMA compatibility and channel concurrency

The sixth four-card model VM captured the complete first PE IPC reply as
four 64-bit words. The first word was zero, the third and fourth encoded
`PERT_HELLO______`, and the second varied by chip. The SDK stopped while
loading `edfs/mid_tokenwise_moe_tw4.edf`; no PE opcode `0x80` had been logged.
The guest SHA-256 was
`037ed3ee53a99a70c8155eb0e9bc7f3c9aa3f9ac58fdc953310434415ffa6ddf`;
the host-visible trace manifest SHA-256 was
`699df11179cc277056965979482e93d508911af2de6996cbfac7809daa40230d`.
The module SHA-256 was
`4fd8324cf358a4d8685fb520983be9a9935ce0a5b17896a10cccb78dd34a43b1`.
This response verifies the hello exchange; it does not verify EDF execution.

The installed 2026.3.1 vendor source at `npu_pdma_uring_cmd.c:629-679`
defines local channel `io_uring_cmd` scatter read, write, local HBM copy and
DMA-BUF commands; `npu_pdma_remote.c:499-543` defines the remote copy
command. The independent module now implements local opcodes 0 through 4 and
remote opcode 0. Its local `read_iter`,
`write_iter` and `llseek` follow the vendor channel file operations in
`npu_pdma.c:747-851`. The address bound is 47.5 GiB of usable HBM, with the
PF BAR4 translation offset of 256 MiB from `npu_address_map.h:43-59`.
The later source-stamped 0.1.0 module adds the installed remote ATS ioctl
and both remote iterator directions; its PCI-free Linux TCG guest completed
the 1/2/0 ATS call sequence with success/`EINVAL`/success. Module SHA-256:
`cd2ce6d5c5deb61d1fe3c5b1b9baf4cf65e01903e2d38547d25b08340bc4bd7c`.
Guest console SHA-256:
`620fed34fc5483145b5bedb2ab3c09a56782ee85bf49abcc3b169c891e9d95b6`.
The dedicated 9d/e3 Linux KVM/VFIO guest executed both peer iterator
directions with 4,096-byte exact payload comparisons. It restored the
original 4,096-byte HBM spans on both cards and returned both host functions
to `furiosa_rngd`; its raw console SHA-256 is
`6d5dc5ca8caa220b3948bba145067fe02165fe11d66b980b178877c3c613f81e`.
The matching `bench.csv` row carries the module, source manifest and
initramfs digests.

The later e3 Linux KVM/VFIO guest allocated a 4,096-byte buffer from the
system DMA heap. Local PDMA opcode 4 moved its contents into HBM and opcode
3 moved a second HBM pattern back into the DMA-BUF. Both commands returned
CQE result zero and both byte comparisons were exact. The probe restored
the original HBM span and returned e3 to the host driver. The guest printed
`DMABUF_WRITE_EXACT=1`, `DMABUF_READ_EXACT=1`,
`DMABUF_HBM_RESTORED=1`, and `DMABUF_PROBE_RC=0` with module SHA-256
`75ad450069db1949f74e75ae08d13aee66dd94ac6a31cc18bd31e48a4cc8a2d0`.
The console is
[`evidence/dmabuf-e3-20260924/boot.log`](evidence/dmabuf-e3-20260924/boot.log),
SHA-256 `6da1d9c9cd7894d969254793bdfa261904bb1da32995e3c28c9d90b72da418eb`.

The e3 P2PMEM Linux KVM/VFIO guest read provider GET_INFO, mapped its
allocated BAR4 extent as a 4 KiB shared VMA, wrote and read the exact
pattern, and restored the original bytes. Its output recorded
`P2PMEM_MMAP_OK length=4096`, `P2PMEM_WRITE_READ_EXACT=1`,
`P2PMEM_RESTORED=1` and `P2PMEM_PROBE_RC=0`. The host driver returned to
`furiosa_rngd`. Its module SHA-256 is
`1258021f6cd94b53fc6d61d508c85d0b4e9d4b140bbd9c7c3ee086f82b4935c7`;
the console is
[`evidence/p2pmem-e3-20260924/boot.log`](evidence/p2pmem-e3-20260924/boot.log),
SHA-256 `cfdbd38ea1bfd947622d11bd787d46353d6801863d35ab2f494ec4895b3e3cab`.
The later e3 guest also supplied its own BDF to GET_DISTANCE and received
distance `0`; it repeated the exact 4 KiB mmap write/read/restore and
returned the host binding to `furiosa_rngd`. Module SHA-256:
`c3a1bf22fe73937bcdf46f9ec1dba18f282cc520bed8e30c536fda10097b56c8`;
console:
[`evidence/p2pmem-distance-e3-20260924/boot.log`](evidence/p2pmem-distance-e3-20260924/boot.log),
SHA-256 `fd6635e2d171cf3a5703c8d35b662b146d985819298e508bcd062ef6a155a4b8`.

The e3 DMA-BUF IOPOLL Linux KVM/VFIO guest submitted each SQE before the
separate poll call. Local opcode 4 and opcode 3 each moved 4,096 bytes,
the driver completed one polling callback per command, and both CQEs were
zero. The probe compared both payloads exactly, restored the original HBM
span, printed `IOPOLL_PROBE_RC=0`, and returned e3 to `furiosa_rngd`.
Module SHA-256:
`c3a1bf22fe73937bcdf46f9ec1dba18f282cc520bed8e30c536fda10097b56c8`;
console:
[`evidence/dmabuf-iopoll-e3-20260924/boot.log`](evidence/dmabuf-iopoll-e3-20260924/boot.log),
SHA-256 `afe91ab1e47d3ded7f4c28a47c9b7a2a081061ad89486b4f55f4128b2fdd0ed1`.

The seventh four-card VM ran the official stable TP32 loader with the first
64 local opcode-1 transfers completing on channels 0–3 of all four cards.
It then returned about 390 `EBUSY` errors before HTTP readiness. Its old
card-wide bridge lock admitted one PLDA operation per card with a two-second
wait, while the loader submitted multiple independent channels. A read-only
BAR0 snapshot after the run found START=0 on all 32 channels and STATUS=1 on
31; npu1/ch4 STATUS=`0x40` is the vendor `stop_by_usr` bit, a STOP trace.
The guest SHA-256 was
`0fa479893d837f814ab4af6f3b0bb4971bf8e1623cf8f72e678802f16a465a5a`;
the trace manifest SHA-256 was
`5607fb29ad117d163af413b4c035eb1c38dae82f8508f7dd02f24bd07836de6d`.
The source snapshot produced module SHA-256
`2b6b16ceafef49e1d722cd140c6520056224907df1fffe4a9f14cd2e3769d249`.
Its wrapper restored all four host functions and reported no QEMU owner.

The subsequent module gives each physical PLDA channel its own lease while
holding a separate active-transfer count across PCI removal. It rejects
reactivation while old transfer references remain, and checks the captured
BAR bridge after waiting for a channel. On an ambiguous DMA START readback
failure, it stops the channel before freeing coherent buffers; an uncertain
STOP retains those allocations. The module SHA-256 is
`fe60750d52f78c73a5c646874ac11ca085c8162d881de9e90238f2886b852a08`;
the source stamp is `b12a620f0c4f90b7884842562197c72ccb90e057d482f498e9db936b2e82c22b`.
Its local suite passed 133/133 checks. The four-card VM outcome is recorded
here. Its 104 GiB KVM/VFIO run bound all four cards and rendered four
installed `furiosa-smi info` rows. The first 64 logged local opcode-1
scatter writes completed across channels 0–3 of all four cards. This print
cap limited later DMA success visibility. The 91 syscall trace files had no
traced `EBUSY`, `EIO` or `EINVAL`. A successful `mmap` at 20:58:59 guest
local time in `custom-serve.trace.360` proves user code continued after the
first-64 serial print cap. Host QEMU logical reads advanced 48,604,106
bytes from 11:59:53 to 12:00:18 UTC, 1.94 MB/s. That file-read rate does
not measure PLDA throughput or identify remaining model bytes. The run was
ended under its 1,200-second bound before EDF or HTTP readiness and
produced zero HTTP token events. The guest transcript SHA-256 is
`3bd891f2c5e5d18cbbd735a3c585da9bd6bc74d776ef5bbb16feb8804518a89d`;
the trace manifest SHA-256 is
`75c2b4bccb562c14b759c7d6d5f738a085432a12a114caa7bc93cae966894c8f`.
The wrapper SHA-256 is
`cd3e0092fe2646f6f16d2757fa3f3aabfd5a8933e26512da917fce73862024fe`.
The host recovered 9d, 9e, e3 and e4 as `furiosa_rngd`, each with a null
driver override, no QEMU process and four populated official SMI rows.

For an isolated VM host with no repository checkout, transfer the reviewed
runner binary, the matching kernel image and the reviewed `.ko`. Place the
module at `<work-dir>/module/furiosa_rngd.ko`, then invoke the runner with
`--work-dir`, `--kernel-image`, `--busybox`, `--kernel-release` and
`--module-sha256`. The digest comes from `sha256sum furiosa_rngd.ko` after the
builder's `verify` command. This mode checks the exact module bytes, its
`sources` stamp and `vermagic` before VM boot. The `--vfio-pci` host check
still applies, and the guest checks the exact count of bound RNGD functions.

## 2026-09-24 four-card GPT-OSS model placement

The bounded Linux KVM/VFIO VM bound 9d, 9e, e3 and e4, loaded the own-driver
module SHA-256 `4c810321dd632f3f09c749a4cb43195fd05370568e1c04a2b1fe0c85afde8a38`,
and entered the published GPT-OSS-120B FXB loader. The local io_uring
opcode-1 completion counters reached 5,369,296,640, 4,096,300,928,
3,773,001,344 and 4,647,289,216 bytes respectively: 17,885,888,128 bytes
total by guest uptime 425.48 seconds. The 540-second host bound ended this
run during model placement, and the wrapper restored all four functions to
`furiosa_rngd` with `(null)` overrides. The model-serving HTTP route reached
its startup phase in a separate future run. The exact console and wrapper
are in [`evidence/gpt-oss-own-4card-20260924`](evidence/gpt-oss-own-4card-20260924),
with console SHA-256
`5c1834f6bbdbb2b0fa5c5b43d26b4092978758ab305f6aca7b12dc89ff2367d0`.
The throughput calculation and module/initramfs provenance occupy the
`model-load-PDMA-io_uring-write-partial` row in [`bench.csv`](bench.csv).

## 2026-09-24 BAR4 DMA-BUF fd mmap on e3

The dedicated Linux KVM/VFIO guest loaded own-driver module
`55ff0155c514870f54401050088cd9849a43b3a90ad87cc529c501dfdda38547`.
BAR4 GET_INFO returned physical start `0x380000000000` and size
`68719476736`. EXPORT_DMABUF returned fd `4` for a 4 KiB span at offset
`268443648`. Shared fd mmap completed exact pattern readback and original
byte restoration. The guest printed `BAR_DMABUF_PROBE_RC=0`, and the wrapper
returned e3 to host `furiosa_rngd`. Console SHA-256:
`2fa29545b3157cb480264d6875c86ff73b69cbf2afa4f49fe3a963807fb549ab`.
Host binding and artifact hashes occupy
[`evidence/bar-dmabuf-e3-20260924/host.txt`](evidence/bar-dmabuf-e3-20260924/host.txt).

## 2026-09-24 BAR4 DMA-BUF PCI attachment on e3

The exported BAR4 fd entered the independent driver's PCI attachment path.
The guest mapped one SG element and completed local io_uring PLDA opcode 4
and opcode 3, 4,096 bytes each. Both CQEs were `0`, both HBM byte
comparisons were exact, and both saved HBM spans were restored. The guest
printed `BAR_DMABUF_PROBE_RC=0`; the host wrapper returned e3 to
`furiosa_rngd`. Module SHA-256:
`55ff0155c514870f54401050088cd9849a43b3a90ad87cc529c501dfdda38547`.
Console SHA-256:
`080bc74a86af3dae08354f3a5c1c7cb7cd8f92ce8a6dec65a136c6c7adb8b41e`.
The console and host artifacts occupy
[`evidence/bar-dmabuf-pdma-e3-20260924`](evidence/bar-dmabuf-pdma-e3-20260924).

## 2026-09-24 current-module official Qwen HTTP on e3

The latest own-driver module SHA-256
`55ff0155c514870f54401050088cd9849a43b3a90ad87cc529c501dfdda38547`
loaded in e3 Linux KVM/VFIO. The official `furiosa-llm serve` command loaded
the published Qwen FXB. The exact shared request JSON produced HTTP 200,
model `furiosa-ai/Qwen2.5-0.5B-Instruct`, 14 prompt tokens, one completion
token and content `Hello`. Host cURL recorded first byte at 0.038779 seconds
and total at 0.038799 seconds. The result is classified
`functional_preflight_concurrent` because 9e and e4 ran other Qwen work.
The cURL transcript SHA-256 is
`a34944cf97374b991023a89da2e74d6de8c5c6b405233ddde8089acaa72843cf`;
JSON SHA-256 is
`3774bc06da764273b434b9f28fad053bba69671055a69cf97394f5ccf5884744`;
server console SHA-256 is
`ca95425548606278f909ebc945b2469a32e7b07a25c16f8a6515478903e3bf9e`.
The wrapper restored e3 to the host `furiosa_rngd` driver. Artifacts occupy
[`evidence/qwen-bar-dmabuf-e3-20260924`](evidence/qwen-bar-dmabuf-e3-20260924).
