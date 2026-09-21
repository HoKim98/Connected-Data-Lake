# RNGD encoding reverse engineering

## Scope and result

The RNGD `tuc` module emits ExecuteTensorUnit and DMA_W controller words, the tag-zero WAIT word,
DMA_W operand zero, and TensorLoop DMA descriptors. These are device-side
controller encodings, distinct from host IPC and PCI DMA encodings. Tensor
arithmetic mode fields, predicates, cluster routing and register-file fields
have also been recovered as detailed below, together with the raw configuration
slice consumer and `LoadSfrFromMemoryArg` fields. A complete serialized SFR image
and executable inference task have not been recovered. No physical execution
or NPU instruction-emulation compatibility is claimed by the byte-layout tests.

The verified object boundaries are summarized here. The final section traces
the configuration aggregate into a raw byte slice consumed by the SFR load
writer. The other wrapper layouts are not established wire layouts.

| Object | Observed extent | Arithmetic block | Evidence |
| --- | --- | --- | --- |
| VectorArithmeticUnit | 0x2f8 bytes | Entire object | Copies at 0x1d67022 and 0x1d66790 |
| Lowering result | At least 0x3e8 bytes written | +0x68, size 0x2f8 | Stores at 0x1d66735 onward |
| Configuration aggregate | 0x528 bytes | +0x230, size 0x2f8 | Copy at 0x1d51b57 |
| Aggregate with tail | 0x588 bytes | Same configuration prefix | Return copy at 0x1d52026 |

The detailed sections identify the byte provenance, decoding method,
independent checks and limits for each claim. Isolated x86 fragment execution
validates recovered transformations; it does not execute NPU inference.

## Input and identification

### Authorization, provenance and handling

The user explicitly authorized reverse engineering and supplied the
`furiosa-npu-sandbox` SSH account for work on its RNGD devices. Hardware
experiments use that account, the installed driver interfaces and ordinary
device-node permissions. No credentials were extracted, access controls
bypassed, or firmware signature checks disabled. The signed bootloader
authenticates the original firmware image through its existing digest check.

Public inputs come from Furiosa's official `furiosa-ai/furiosa-opt` repository
and its v0.8.1 release asset, with revisions and hashes recorded below. The
pinned repository contains an
[Apache-2.0 LICENSE](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/LICENSE).
The downloaded tool archive also includes `THIRD-PARTY-LICENSES`; those
dependency notices are recorded as such, rather than treated as a separate
license grant for every embedded component. Bootstrap and service firmware
were taken from the repository's `furiosa-opt-rt/prebuilt` directory.

The installed driver source was read from the sandbox's
`/usr/src/furiosa-driver-rngd-2026.3.1` directory. Its source headers carry
Furiosa proprietary/confidential and reproduction-restriction notices.
Inspected files were copied to a temporary local analysis directory; they
are not vendored or redistributed in this repository. The implementation
records interface facts such as descriptor widths, ioctl numbers, state
values and observed responses, with independently written serializers and
probes. Vendor compiler and firmware binaries likewise remain external
inputs and are not included as crate assets.

Methods comprise source inspection, ELF/archive parsing, disassembly,
isolated instruction-fragment emulation, independent encoding checks, and
authorized hardware experiments. The same investigator analyzed the inputs
and wrote the implementation; this is not represented as a separate-team
clean-room process. Weaver and the vendor compiler pipeline were not invoked.
The public host runtime was built only for the explicitly identified
compatibility reference experiment.

### Hardware discovery ABI

The sandbox exposes four PCI devices with vendor/device `1ed2:0001`, bound to
`furiosa_rngd`, driver package `2026.3.1`, and firmware `2026.2.2` (`c96cc0d`).
Read-only inspection uses `inspect-npu-host.py`; the Rust `discover` example
independently checks management attributes and PCI configuration headers.
It successfully enumerates BDFs `0000:81:00.0`, `0000:9d:00.0`, `0000:9e:00.0`
and `0000:e4:00.0`. This validates discovery only.

The installed source file
`/usr/src/furiosa-driver-rngd-2026.3.1/src/npu_mgmt_ncdev.c`, SHA256
`dd95fe9c69b0593dcfc5d6f1831042fa200129094fd5e935f139d86fa7037cd8`,
provides the health attribute semantics. Inspection of `device_state_show`
establishes that a hardware error returns one, otherwise the successful
device-alive response is negated: zero means healthy. The hardware reports
zero. Consequently RNGD discovery must not reuse Warboy's `alive == 1` test.
The regression fixture checks both architectures and rejects nonzero or
malformed RNGD health values. No vendor source is copied into the crate.

### Installed driver and reference runtime compatibility

A standalone host program linked only the pinned public `furiosa-opt-rt` and
Tokio, then requested `Device::builder((1, 1)).among([3]).open()`. Its intended
test allocated 4096 bytes, wrote the pattern `(index * 73 + 19) & 255`, read it
back and compared all bytes. It did not load a tensor model or invoke a
compiler pipeline. The unmodified reference failed before boot with
`asking PDMA capabilities: EINVAL`. A temporary diagnostic change bypassed
only that capability check for this pageable-memory test; the next failure
was `asking for the usable window: EINVAL`. Neither attempt reached the DMA
roundtrip. Subsequent sysfs inspection reported every npu3 PE unoccupied and
`device_state` zero.

Inspection of the installed driver explains these failures and identifies a
further incompatibility:

| Interface | Pinned public runtime requirement | Installed driver 2026.3.1 |
| --- | --- | --- |
| PDMA capability query | ioctl type `N`, number 0 | Not in the PDMA ioctl dispatch table |
| BAR4 available window | ioctl type `N`, number 2 | BAR information is number 0; number 2 is absent |
| PE completion mapping | Dedicated completion-queue mapping region | `npu_pe_ncdev_mmap` permits only offset zero and maps allocation status |

Changing ioctl numbers alone is insufficient: BAR physical geometry is not
automatically the runtime's usable allocation window, and an allocation-status
page cannot serve as a completion queue. The installed PE driver instead
exposes `NPU_PE_URING_CMD_IPC`; the transport probe below verifies that path.
A general tensor execution runtime still needs integration. Existing mapped-file
ring tests establish their modeled ABI, not compatibility with this driver.

The inspected installed-source inputs have these SHA256 hashes:

- `include/npu_pdma_uapi.h`:
  `5fa4e0a9104ac7ed0ba5969811b53b7e774f5ec10550e15abd0baaba57344733`
- `include/npu_bar_uapi.h`:
  `a400cd5dd04bd420b9685d94b9f831738226c8568c4787e91242c2940353c326`
- `src/npu_pe_ncdev.c`:
  `aa648ba54d18d121b675fd0d14049416c22a98c9d8da25fdd09565be78dcaece`

### Live PE IPC, DMA and firmware bootstrap

`examples/rngd-boot.rs` implements the installed ABI without linking the
upstream host runtime. It uses `wasm-direct-core`'s blocking ioctl primitive
and `io-uring::UringCmd16` for the kernel command; the core's generic io_uring
submission functions are private. `transport::ipc_command` emits the command
descriptor directly: buffer pointer at byte 0, capacity at 8, input length at
10, and zero reserved bytes 12–15. Command opcode is zero. The driver adds
the ring header with opcode one and its own request ID. Maximum input is 1000
bytes, since the 127-slot ring reserves one slot and an eight-byte header.
CQE result zero indicates successful delivery; response bytes carry the
firmware status. The driver does not return response length in the CQE.

The probe stages the signed bootloader through PDMA ioctl `N/4`, opens PE0,
and sends three zero words. Actual npu3 returns `[1, 0, 0]` (`BadRange`),
establishing a device-produced reply without reading a candidate HBM address.
For a full bootstrap it configures the PE HBM window through management
ioctl `N/3`, transfers the firmware through PDMA ioctl `N/2`, and reads all
53,248 bytes back through PDMA ioctl `N/3`. Every byte must match before boot.

The validated sandbox address pair is PDMA address `0xc020100000` and PE
boot address `0xc010100000`, with configured HBM base `0xc020000000` and size
`48 GiB - 512 MiB`. Neither identical addresses nor subtracting 512 MiB
produced the image magic; subtracting 256 MiB produced `Booted` and a valid
firmware initialization response. This is an experimentally established
translation for this PF/driver configuration, not a universal VF address rule.
The driver source distinguishes the PF's 256 MiB DRAM offset from the VF's
zero offset; future discovery must select the appropriate mapping.

The boot request is `[PE address, image length, token=0]`. The actual response
is `[0, 0, 0]`. To verify execution beyond the bootloader acknowledgment, the
probe directly emits an ABI-v1 `Initialize` frame for chip 3, rank 0, one
member, column 0, five-second timeout and log level zero. The returned words
are `[0x0000000200020001, 0x0000000000010003, 0]`, encoding `Initialized` for
that identity. Both CQEs return zero and their host tags match. Post-exit
management attributes show all eight PEs unoccupied and healthy state zero.

Images are the pinned source checkout's `furiosa-opt-rt/prebuilt` files:

- `furiosa-opt-bootloader.signed`, SHA256
  `b415bdedd9e886f1a411e37af61471129efed2fb370bb1b2cf43cded83df8543`
- `furiosa-opt-firmware.bin`, SHA256
  `f3220fc409407cc197cda14d0f77f30e38cfc8ef6c42e1f93d3df4b771dc4486`

These are bootstrap/service firmware, not compiled tensor models. No Weaver
or vendor compiler is invoked. This verifies real hardware transport and
firmware service operation; it does not verify native tensor inference or VM
passthrough inference. Reproduce with the `rngd-boot` command in the README.

### Task entry, exit and negative controls

The optional `task-probe` argument to `rngd-boot` tests the transition from a
running firmware service to a task supplied by this crate. It uses `Image`
to encode one chunk and one PE, no weight, stacks or user slots. The task
bytes in the raw-return negative control are
`00 00 80 52 c0 03 5f d6`: AArch64 `mov w0, #0; ret`, emitted
literally, without a compiler. This is an entry/return probe, not tensor code.
The image is copied to PDMA address `0xc020200000`; its corresponding PE
address `0xc010200000` is placed in a direct ABI-v1 `Launch` frame with two
zero static arguments, token one, and profiling disabled. The command uses
64 input bytes and a 1000-byte response buffer.

On the sandbox, boot and initialization completed but this launch produced
no CQE before an external 25-second `timeout` terminated the process with
status 124. The firmware had been configured with a five-second launch
limit; that setting did not yield an observable completion for this probe.
All PE occupancy flags returned to zero, device health remained zero, and
an independent subsequent boot/initialization probe succeeded. These results
alone do not establish that the task bytes were executed. The coroutine
inspection below explains why ordinary `ret` does not constitute task exit.

The `image-probe` control changes only the image's first magic byte to zero,
using the same staging address and Launch frame. Hardware immediately returns
CQE status zero with words `[0x0000000100030001, 7, 0]`: ABI-v1 `Launched`
with `BAD_IMAGE`, as defined by the pinned `ipc/src/status.rs`. This is not
the `Failed` variant, which carries a task panic message. The successful
control establishes delivery of Launch requests and access to the staged
image parser at the chosen address. It narrows the raw-return probe's stall
to the path taken after accepting the image, without proving instruction
execution. Only the three response words are inspected; remaining buffer
bytes can still contain the original request.

The public [runtime design](https://github.com/furiosa-ai/furiosa-opt/blob/9b9cf0fdc78df00cdc430eae725a5ad9084a735e/furiosa-opt-rt/DESIGN.md)
describes tasks yielding through firmware syscalls and then exiting, but does
not specify their encoding. Static inspection of the pinned 53,248-byte
firmware with Capstone, decoding aligned AArch64 words at load base `0x10000`,
finds an indirect callback at `0x154c0` loaded from pointer slot `0xffff8`.
Its surrounding code drains a hardware event counter and calls with `w0=0`;
there is no evidence identifying it as the task entry. It must not be used
as an inferred task ABI.

Following the image parser at `0x12d50` from its call at `0x17c98` reaches
the actual coroutine setup and dispatch:

| Firmware address | Recovered operation |
| --- | --- |
| `0x183e4`–`0x18414` | Zero 88 bytes at `0x35ffa0`, put the task entry at `0x35fff8`, select that frame with `SP_EL0` |
| `0x184cc` | Call switch routine `0x110c0` |
| `0x110c0`–`0x11100` | Save x19–x30 in 96 bytes, toggle `SPSel`, restore x19–x30 from the other stack, return through restored x30 |
| `0x184d0`–`0x18578` | Decode the task's returned x0; a value with only its low eight bits set selects exit |
| `0x18ab8`–`0x18ac4` | Extract those eight bits as the launch status |

At first entry x30 still names the task's entry, explaining why an ordinary
return re-enters the task instead of switching back. `task::exit(status)`
therefore emits `mov x0, #status; mov w9, #0x10c0; movk w9, #1, lsl #16;
br x9`. The zero-status encoding is
`00 00 80 d2 09 18 82 52 29 00 a0 72 20 01 1f d6`.
On npu2 it produces CQE status zero and response words
`[0x0000000100030001, 0, 0]`, a successful `Launched` frame. The normal
`task-probe` now uses this emitter; a supplied file can reproduce the raw-ret
negative control. This establishes direct control-code execution on RNGD,
not tensor arithmetic.
As a nonzero control, the Rust emitter's `exit(37)` returns
`[0x0000000100030001, 37, 0]` on npu2. The probe deliberately exits with an
error for that result because it accepts only successful launches; the CQE
itself is successful and carries the chosen task status. This distinguishes
the executed instruction's result from the parser's fixed `BAD_IMAGE` code.

`verify-rngd-task-exit.py` independently executes the emitted 16 bytes and
the pinned firmware slice `[0x110c0, 0x11104)` under Unicorn. Instruction and
write guards restrict execution to those two fragments and writes to the
96-byte task save area. It checks all 12 saved registers, all 12 restored
registers, the restored stack pointer, exit status and return PC. The zero
and status-37 cases each complete in 21 instructions. Rust tests bind the emitter to the
hardware-tested bytes and check the full eight-bit status field. The example
checks the firmware hash before using this version-specific switch address.

Reproduction after building the example:

```sh
timeout 25 ./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin task-probe
timeout 25 ./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin image-probe
```

### Direct TUC DMA task and hardware readback

`task::dma_copy_32` emits 192 bytes of AArch64 instructions followed by
padding and a 256-byte TensorLoop descriptor. The task uses PC-relative ADR
to locate the descriptor at offset 256. It requires the firmware's aligned
task placement, an idle TUC queue and exclusive use of TUC registers 0–3.
The embedded `run_tdma_and_wait` implementation establishes the register
operands: the local descriptor address, three `0xffffffff` inactive-PE
sentinels, DMA_W and a tag-zero WAIT. The emitted command words are
`0x2c002106` and `0x22010000`. No vendor compiler pipeline generates these
instructions or descriptors.

The task reads MMIO head/tail, rejects a nonempty queue with status 1,
writes the operands and two queue entries, performs `DSB SY`, and publishes
the wrapped tail. It polls for head equality for at most `0x100000`
iterations, returning status 2 on exhaustion and status 0 on completion.
This bounded diagnostic owns the entire queue; it is not a replacement for
the shared-runtime register allocator or interrupt completion protocol.

The `rngd-boot dma-probe` hardware check on npu2 initializes a 32-byte source
with `(index * 7 + 19) mod 256` and a separate destination with `0xa5` using
host PDMA. Device-visible source/destination addresses are `0xc010300000`
and `0xc010400000`; their installed-driver PDMA addresses are
`0xc020300000` and `0xc020400000`. The directly generated task returns a
successful Launched frame. A subsequent PDMA destination readback matches
all 32 source bytes, beginning `13 1a 21 28` and ending `d7 de e5 ec`.
The task does not perform ARM loads/stores of the payload: the TUC submits
the Tensor DMA transfer. This establishes hardware DMA execution, not
native tensor arithmetic or inference.

`verify-rngd-dma-task.py --task FILE` executes the emitted Rust task in
Unicorn with synthetic MMIO for tails 0, 1, 62 and 63. Completion, busy and
timeout cases all pass. The checker verifies the exact seven writes,
descriptor relocation, wraparound, no writes on rejection and exit status.
It does not emulate DMA; hardware readback supplies that separate evidence.
The Rust descriptor/exit tests also pass in an actual QEMU Linux guest.
`validate-npu-vm.py --test-binary FILE` supports prebuilt test harnesses and
uses a distinct selected-tests marker, never the full-suite marker. This
allows fresh tests to run while unrelated missing workspace members prevent
Cargo from loading the workspace; it does not establish a fresh full-suite
Cargo run. Direct `rustc` builds of the current crate's ten integration
harnesses in both minimal and full (`std,linux,tracing`) configurations pass
25 and 32 tests respectively on the host and in QEMU Linux. Debug sections
were stripped from the temporary executables to fit the 1 GiB guest's
initramfs; the initial unstripped package exhausted guest memory and failed
to unpack. These 57 passing tests cover this crate, not a fresh run of the
separate `wasm-direct-core` Cargo test target.

Reproduction of the hardware check:

```sh
timeout 25 ./rngd-boot 2 furiosa-opt-bootloader.signed furiosa-opt-firmware.bin dma-probe
```

### Hardware error and recovery boundary

After repeated raw-return probes and a read-only BAR2 scratchpad-address
experiment, npu3 failed PE open with an administrative-command timeout and
reported `device_state=1`. The BAR2 read at offset `0x10000` returned all
ones; it did not establish access to scratchpad contents. The available
evidence does not isolate which operation caused the error.

Using the supplied account's existing Docker service, a root container read
the relevant kernel messages and reset only idle PCI function `0000:e4:00.0`.
The recovery attempts unbound that function, issued FLR, and rebound it;
then tried a secondary-bus reset after verifying it was the bridge's sole
endpoint. Both reset calls completed, but device health remained one. The
original `flr bus` method list was restored. No other PCI endpoint was reset,
and no host reboot or power cycle was performed. npu3 remains unavailable to
these probes; npu2 completed the direct coroutine-exit validation. The example
now checks the selected device's health before staging a bootloader.

### Compiler analysis input

The input is the official [v0.8.1 release archive](https://github.com/furiosa-ai/furiosa-opt/releases/download/v0.8.1/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu.tgz).
Its SHA256 is
`a686eff16509750424070016f67ac1f6e54662f3f000ffc3ec9ba3571a2c6cf7`.
The corresponding public source checkout is
`9b9cf0fdc78df00cdc430eae725a5ad9084a735e`.
The examined member is `cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver`.

The archive supplies bytes for static inspection and the isolated fragment
emulation described below. Neither its compiler pipeline nor Weaver was
invoked, linked into this crate, or used to compile test models. No access controls were bypassed. The archive
and extracted vendor files are not vendored in this repository.

## Reproduction

```sh
curl -fL https://github.com/furiosa-ai/furiosa-opt/releases/download/v0.8.1/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu.tgz -o /tmp/furiosa-tools.tgz
sha256sum /tmp/furiosa-tools.tgz
tar -xzf /tmp/furiosa-tools.tgz -C /tmp
nm -C /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver
strings /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver > /tmp/furiosa-strings.txt
rg -n 'TUC_COMMAND_|tuc_command_t|dma_w_operand0_t|dma_desc_t' /tmp/furiosa-strings.txt
```

`nm` reports no symbols. `strings` reveals embedded C headers, including
`pe.h`, `tuc.h` and `span.h`. Ordinary `strings` drops short lines such as
braces, so it must not be used as an exact source extractor. For exact
inspection, read the original ELF as bytes, locate `#ifndef _TUC_H` at file
offset `0x137e1cf`, and stop after the matching `#endif // _TUC_H`.
`#ifndef _PE_H` starts at `0x137a7c4`. Do not stop only at the next NUL:
adjacent embedded headers and an archive header share that byte region.
These offsets apply only to the identified release member.

The recovered definitions establish the following layout under the
little-endian AArch64 C ABI used by the device runtime:

| Encoding | Fields |
| --- | --- |
| TUC command, 32 bits | option bit 0; operands 3, 2, 1, 0 at bits 1, 7, 13, 19, six bits each; opcode at bit 25, seven bits |
| DMA_W opcode | 22 |
| WAIT opcode | 17; embedded tag-zero example additionally sets bit 16 |
| DMA_W operand zero | descriptor address bits 0–39; completion tag bits 40–45; reserved bit 46; profiling bit 47; profile ID bits 48–63 |
| TensorLoop descriptor | 256-byte size and alignment; metadata at 0, indirect metadata at 8, source at 16, destination at 24 |
| Descriptor iteration arrays | eight u16 source limits at 32, eight i32 source strides at 48, destination limits at 80 and strides at 96; indirect indices at 128 |

The embedded runtime permits 32 live DMA completion IDs despite the six-bit
wire field. The encoder enforces that tighter limit. It also rejects invalid
register indices and unaligned/out-of-range descriptor addresses. It writes
zero to reserved fields. TensorLoop encoding leaves indirect metadata and
indices zero. Runtime address ownership and source/destination extents remain
transport responsibilities; this serializer does not establish them.

## Independent verification

`tests/reference/tuc-oracle.c` is a small C layout oracle, independently
expressing the recovered field declarations. It checks C structure offsets
and generates packed words using compiler bitfield layout, while Rust uses
explicit shifts and little-endian byte writes:

```sh
cc -std=c11 -Wall -Wextra -Werror contrib/polytime-machine-npu/tests/reference/tuc-oracle.c -o /tmp/tuc-oracle
/tmp/tuc-oracle
cargo test -p polytime-machine-npu --all-features --test tuc_encoding
```

Expected C output: `2c084188 abcd9f1234567800`. Both the C assertions and Rust
checks pass on the x86_64 little-endian host. This checks layout, including
negative stride representation, not DMA execution. The Rust tests also run
inside the Linux/QEMU suite. The oracle has not been run on an RNGD processor.

## Missing execution boundary

The extracted runtime headers do not specify the complete tensor arithmetic
command payloads or prove how a newly emitted task should integrate with
signed device firmware. The binary contains additional diagnostic names for
register-file loads and tensor operations, but names alone cannot determine
bit offsets or semantics. No arbitrary opcode or CPU inference substitute
has been introduced. Recovering arithmetic payloads, constructing a valid
task entry, and checking actual inference against an independent executor
remain required before this backend can be called complete.

## Static recovery of native register-file argument fields

The extracted driver member has SHA256
`32e7654f5f906ffd9c8542492f241b00e1ba3783105641cc6946d41f258ab049`.
`hack/polytime/furiosa-npu/inspect-rngd-isa.py` verifies this fingerprint before parsing
ELF64 sections, finding RIP-relative LEA candidates for field diagnostics,
and resolving the relevant `R_X86_64_RELATIVE` relocation. It reads bytes
only. Optional disassembly invokes `objdump`, never the inspected binary:

```sh
python3 hack/polytime/furiosa-npu/inspect-rngd-isa.py /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver --disassemble /tmp/rngd-isa.dis
```

The checked-in `tests/reference/rngd-static-analysis.json` records this
command's JSON output. Candidate LEAs are byte-pattern matches; only those
checked at actual instruction boundaries in disassembly are used as evidence.
ELF virtual addresses below differ conceptually from file offsets. Function
ranges were checked with `.eh_frame` FDE entries using pyelftools; disassembly
uses GNU objdump with Intel syntax. Neither pyelftools nor objdump is a crate
build dependency.

`LoadRegisterFileArg0.fetch_base` at virtual address `0x1584e77` is referenced
by `0x63ab8a5`. Its containing function is `[0x63ab500, 0x63ab9a8)`. Following
that function's successful branch identifies three argument-word stores at
`0x63ab842`, `0x63ab846` and `0x63ab84a`. The last store is the recovered
`LoadRegisterFileArg2` word encoded by `register_file::WriteRows`.

| Field | Width / low bit | Validation and assembly evidence |
| --- | --- | --- |
| row base | 12 / 0 | load into RDX at `0x63ab6ec`; compare against 0x1000 at `0x63ab6f1`; OR at `0x63ab826` |
| row count | 12 / 16 | load into R8 at `0x63ab709`; compare against 0x1000 at `0x63ab70e`; split low eight bits at `0x63ab81e` and high four at `0x63ab80f` |
| MAC rows | 4 / 28 | R9 compared against 0xf at `0x63ab758`; shifted by four at `0x63ab813` and merged into the upper row-count byte, then shifted by 24 at `0x63ab82d` |
| flits per period | 12 / 32 | R15W copied to EDI at `0x63ab763`; compare against 0x1000; shift by 32 at `0x63ab834` |
| valid flits per period | 12 / 48 | R13W copied to ESI at `0x63ab773`; compare against 0x1000; shift by 48 at `0x63ab83b` |

The error branches for these five checks reference the corresponding named
field diagnostics at `0x63ab8ef`, `0x63ab914`, `0x63ab939`, `0x63ab95e` and
`0x63ab983`. Reserved bits 12–15, 44–47 and 60–63 remain zero. The Rust
serializer reproduces these widths and offsets without using vendor code.
The C oracle independently packs the same fields using C bitfields and
asserts `0x045601235def0abc` for mixed, nonuniform inputs. Rust additionally
checks maximum widths and rejects overflow of each field. This oracle checks
the translation of recovered layout into Rust; it is not an independent
hardware execution oracle.

Two further findings narrow the remaining analysis:

- `LoadSfrArg0.fetch_base` and `fetch_limit` checks belong to
  `[0x19236b0, 0x1923ef1)`. The successful path at `0x1923a14` combines two
  24-bit fields and an upper 16-bit value. The neighboring argument and
  complete command semantics still require verification.
- `VectorUnitOpMode.op_mode` is checked against the high nibble of AL and
  masked to four bits at `0x1d14c03`–`0x1d14c0a`. The indirect call slot
  `0x72422e8` resolves to `0x6c8c660`, whose dispatch table starts at
  `0x15aa508`. The input enum discriminant is not itself the hardware mode:
  most branches return the second argument, some mask it to one bit, and
  one reads a conversion table. Assigning arithmetic opcodes from the enum
  discriminants would therefore be incorrect.

No mode-to-arithmetic mapping, complete tensor command sequence or inference
executor is established by these findings. They provide reproducible entry
points for finishing that recovery, and one directly emitted native argument
word needed by the future tensor instruction emitter.

### Vector configuration call chain

The panic location referenced at `0x6fb33a0` contains the original source
path `crates/npu-isa/src/sfr/renegade/vector_common_unit.rs`, line 104,
column 5. This is a Rust panic-location structure containing a string pointer,
length, line and column; it is not recovered source text. The corresponding
TRF location at `0x71affb8` identifies `crates/npu-isa/src/sfr/renegade/tuc.rs`,
line 404, column 9. The static inspector now decodes both structures.

The following relocation targets connect the checked vector-mode constructor
to subsequent field-setting routines:

| ELF relocation slot | Target | Observed role |
| --- | --- | --- |
| `0x72422e8` | `0x6c8c660` | Internal tagged-mode dispatch |
| `0x72422f0` | `0x6c89270` | Copies three 32-bit values into a 24-byte object |
| `0x7242300` | `0x6c891f0` | Calls the next setter and copies the resulting 24-byte object |
| `0x7242288` | `0x6c88c00` | Setter called by the preceding wrapper; remaining analysis target |
| `0x7242360` | `0x6c8d480` | Tagged routing updates in a larger configuration object |

At `0x6c89273`–`0x6c8927c`, the first two values are copied as one 64-bit
quantity to offset 8, and the third is copied to offset 16. Together with
the mode constructor this establishes an in-memory object layout, but does
not by itself establish its final serialized SFR layout. No additional wire
encoder has been introduced from that observation alone.

The dispatch has 22 entries. Tags 4, 5, 6, 7 and 21 mask the second input to
one bit; tag 14 uses a lookup with values `[0,1,2,4,5,6,7,8,9,10]`; the other
tags return the second input unchanged. The inspector records all dispatch
targets and lookup bytes. These are internal tags and must not be exposed as
hardware arithmetic opcodes. The nearby formatting tables at `0x16220c0`
and `0x15aac44` print four condition names (`False`, `True`, `Equal`,
`NotEqual`); reading adjacent data as more arithmetic names is invalid.
The semantic association of a tagged mode with a physical ALU and its final
SFR offset still needs to be established.

A comparison input was also inspected to check for unstripped symbols:
[official v0.2.0 archive](https://github.com/furiosa-ai/furiosa-opt/releases/download/v0.2.0/cargo-furiosa-opt-v0.2.0-x86_64-unknown-linux-gnu.tgz),
SHA256 `6d8e8ffc08cd4c916fadb845c1611454b92964542e36e0f10da111f68a1c2510`.
Its `furiosa-opt-driver` member has SHA256
`c009c2b9d25186f0ebc062ff3cd20e86cfa9b59afa74eb5d8cd79ca85355d265`.
`nm -C` reports no symbols for that member too. It was not executed and
its layouts are not mixed into the pinned v0.8.1 encoder.

### Vector predicate field recovery

The setter at `[0x6c88c00, 0x6c89153)` walks an internal condition map and
patches the first eight bytes of the vector-mode object. Its jump table at
`0x15aa468` maps internal targets 0–4 to `0x6c88ded`, `0x6c88e3e`,
`0x6c88d92`, `0x6c88d49` and `0x6c88e99`. Named error strings identify these
as reg0, reg1, reg2, rhs_or_rf and acc respectively. The order of the last
two targets differs from their order in the diagnostic string block.

| Target | Comparison low bit (2 bits) | ID low bit (4 bits) | Mask low bit (4 bits) |
| --- | --- | --- | --- |
| reg0 | 8 | 24 | 28 |
| reg1 | 10 | 32 | 36 |
| reg2 | 12 | 40 | 44 |
| rhs_or_rf | 16 | 48 | 52 |
| acc | 18 | 56 | 60 |

For example, the rhs_or_rf branch at `0x6c88d49` masks byte 2 with `0xfc`
and ORs the comparison, then writes the ID to the low nibble of byte 6 and
its mask to the high nibble. Its error branches at `0x6c88f6f`, `0x6c88f4d`
and `0x6c88f2b` refer to the matching rhs_or_rf field names. The acc branch
masks byte 2 with `0xf3`, shifts its comparison by two and writes byte 7.
The other branches use byte 1's three low two-bit fields and bytes 3–5.
The compiled code checks comparison <= 3, ID <= 15 and mask <= 15.

`vector::Predicate::apply` reproduces those field writes on an existing
little-endian eight-byte word. It preserves all unrelated bits, including
arithmetic mode and reserved fields, and rejects invalid values before
changing the caller's buffer. It accepts comparison codes as raw hardware
values because their semantics have not been linked conclusively to the
nearby condition-formatting enum. It does not construct a complete vector
instruction or infer its arithmetic operation.

The C oracle uses a separate bitfield layout and initializes the whole word
to ones before assigning five distinct predicates. Both it and Rust produce
`0xa987654321f3e4ff`, verifying that neighboring and reserved bits remain
unchanged. Rust additionally checks that each overflowing input leaves the
original word intact. These tests cover field construction; hardware
predicate evaluation and inference execution remain unverified.


## Isolated machine-code differential check

`hack/polytime/furiosa-npu/verify-rngd-mode-fragment.py` uses Unicorn 2.1.4 and
pyelftools 0.30 to emulate the exact 54-byte x86-64 conversion function at
`[0x6c8c660,0x6c8c696)`. This evaluates recovered machine code; it is a
different operation from the static inspector and is explicitly recorded
as such. No ELF entry point, dynamic loader, vendor runtime initialization,
model compiler or Weaver entry point runs.

The script verifies the full driver SHA256 before reading it. It maps only
the fragment, its 22-entry relative dispatch table, its ten-byte conversion
table, a private stack and a return sentinel into the emulator. Other bytes
in the code page contain trap instructions. A code hook rejects execution
outside the identified fragment, and each call has a 32-instruction budget.
Table pages are read-only; no host syscall or device bridge is provided.
The script checks that the function returns before accepting its result.

```sh
python3 -m venv /tmp/rngd-re
/tmp/rngd-re/bin/pip install unicorn==2.1.4 pyelftools==0.30
/tmp/rngd-re/bin/python hack/polytime/furiosa-npu/verify-rngd-mode-fragment.py /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver
```

For every internal tag other than 14, inputs 0–15 are compared against the
statically recovered formula. Tag 14 uses inputs 0–9, the established lookup
table extent. All 346 cases pass. The complete results are stored in
`tests/reference/rngd-mode-fragment.json`. This checks the actual extracted
machine-code behavior against the independent formula, without adopting
compiler-generated NPU programs as this crate's output.

The other tags' selected test inputs characterize the machine function;
they are not a claim that every value is semantically valid for the internal
Rust enum. The function consumes already-lowered tags, and still does not
establish their correspondence to named arithmetic operations or final SFR
placement. Native NPU inference remains unverified. This emulation is an
analysis tool, not a CPU fallback in the machine crate.

## Internal unit and routing names

The static inspector also recovers ten internal enum name tables from the
same pinned ELF. These are compiler data representations, not assignments
of hardware opcodes. To locate them, search `.rodata` for arithmetic names,
then look for signed 32-bit relative pointers to those strings. Validate
each candidate against the formatter's instruction boundaries and its
separate 64-bit string-length table. Reading adjacent concatenated strings
alone gives the wrong ordering: `LogicAnd` and `LogicXor`, for example, are
stored outside the main arithmetic-name string block.

The formatter at `[0x6c7ad00,0x6c7ad28)` reads the internal tag byte through
`rdi`, indexes lengths at `0x15a90b0`, indexes signed relative pointers at
`0x15a91a8`, adds that pointer table's base, and tail-calls the formatting
function through slot `0x7245818`. The exact lengths distinguish
`ReduceFpDiv` from the adjacent `ClipAdd` text. Its 31 entries are:

| Internal tags | Names in tag order |
| --- | --- |
| 0–5 | Branch, LogicAnd, LogicOr, LogicXor, LogicLshift, LogicRshift |
| 6–10 | FxpAdd, FxpLshift, FxpMul, FxpRshift, FpFma |
| 11–15 | FpFpu, FpExp, FpMul0, FpMul1, ReduceFpDiv |
| 16–20 | ClipAdd, ClipMax, ClipMin, SplitLayer, GReduceMul |
| 21–25 | GReduceAdd, GReduceMax, GReduceMin, ReduceAccTree, WriteCache |
| 26–30 | FxpToFp, FpToFxp, Filter, WriteVrf, ConcatLayer |

This 31-entry table is distinct from the 22-tag mode conversion function.
No index-wise correspondence between them has been established. Emitting
these tags as native opcodes would therefore be unsupported.

The neighboring formatters expose routing, rounding, reduction and indexer
names. The inspector records their exact table addresses and every tag/name
pair in `tests/reference/rngd-static-analysis.json`. For example,
`0x6c791a0` formats `Hang, ToAnd, ToOr, ToXor, ToLshift, ToRshift,
ToClusterIo`; `0x6c79f50` formats `Hang, ToAdd, ToLshift, ToMul, ToRshift,
ToClusterIo`; and `0x6c79f80` formats `Hang, ToFma, ToFpu, ToExp, ToMul0,
ToMul1, ToClusterIo`. These decoded names provide anchors for tracing
cluster source selection; the formatter alone does not prove their
serialized bit positions.

Reproduce this result with the static inspector command above. It requires
no Capstone or Unicorn dependency and executes no vendor code. The bounded
disassembly output includes the 31-entry formatter. The inspector's hash
check rejects other versions instead of silently applying these addresses
to a different binary. Neither name-table recovery nor the isolated mode
conversion check verifies an executable tensor arithmetic program.

## Fixed-point cluster source fields

The packed `VectorUnitFxpClusterSource` formatter at
`[0x6c79c50,0x6c79f43)` supplies a link between bit positions and the recovered
routing names. Its opening string identifies the packed type. Each field
extracts three bits, rejects values above five, and dispatches through a
six-entry relative jump table. The selected branch writes a zero result
discriminant followed by the decoded enum tag. All five tables map encoded
values 0–5 to tags 0–5. Each successful field passes the same Debug vtable at
`0x71e2300`; its method relocation at `0x71e2318` resolves to `0x6c79f50`,
the verified `Hang, ToAdd, ToLshift, ToMul, ToRshift, ToClusterIo` formatter.
This establishes the field codes independently of adjacent string order.

| Field | Low bit | Width | Decoder jump table |
| --- | --- | --- | --- |
| add_source | 0 | 3 | 0x15a8310 |
| lshift_source | 4 | 3 | 0x15a8328 |
| mul_source | 8 | 3 | 0x15a8340 |
| rshift_source | 12 | 3 | 0x15a8358 |
| cluster_io_source | 16 | 3 | 0x15a8370 |

The static inspector checks the branch instruction pattern, extracts each
result tag and records that method relocation. `FxpClusterSources::apply`
patches only these fields in a three-byte buffer. It preserves the gaps and
the final byte's upper five bits. Starting from all ones, selections
1,2,3,4,5 produce `a9 cb fd`; selecting Hang for every field subsequently
produces `88 88 f8`. A separately declared C bitfield union checks the mixed
case as `0xfffdcba9`, including the untouched fourth byte.

`hack/polytime/furiosa-npu/verify-rngd-fxp-sources.py` additionally executes five isolated
x86 decoder fragments with Unicorn 2.1.4 and pyelftools 0.30. Each fragment
has only its extracted code, read-only dispatch data, a three-byte input
and private stack. Other code-page bytes trap; an execution hook rejects
escape, and the instruction budget is 32. The high-nibble fragments receive
in R14 the original byte loaded by the preceding formatter fragment. Host
formatting callbacks, ELF initialization and compiler pipelines do not run.
Each run must reach the exact extracted join address and write the expected
result discriminant/tag pair. For each field, the check enumerates all 256
input-byte values, retaining the 192 whose selected three bits encode 0–5.
Thus all variations in the other five bits are covered. All 960 cases pass;
values 6 and 7 take separate invalid-pattern formatting paths and are not
claimed as tested here.

```sh
/tmp/rngd-re/bin/python hack/polytime/furiosa-npu/verify-rngd-fxp-sources.py /tmp/cargo-furiosa-opt-v0.8.1-x86_64-unknown-linux-gnu/furiosa-opt-driver
```

Results are recorded in `tests/reference/rngd-fxp-sources.json`. The new
Rust encoding test also passes in the Linux QEMU guest. These findings
establish packed field encoding and decoding, but do not yet locate this
object in a complete serialized SFR image, establish arithmetic scheduling,
or verify native tensor inference.

## Parent vector arithmetic object

Following the packed source formatter's references establishes its parent
object. Resolve `.rela.dyn` slot `0x7241f20` to `0x6c79c50`. The wrapper at
`0x6c79800` dereferences its first argument and tail-calls through that slot.
The Debug vtable method at `0x71e53f0` points to this wrapper. The parent
formatter references that vtable's base, `0x71e53d8`, at `0x6ca50bb`.
Its opening string at `0x15abfce` identifies `VectorArithmeticUnit`.

The parent formatter begins at `0x6ca4d00`. Its prologue constructs pointers
to fields relative to the input object, stores those pointers in stack
slots, then passes the slots with explicit field names to Debug. This
establishes the following in-memory offsets:

| Parent field | Object offset | Pointer construction | Pointer stack slot |
| --- | --- | --- | --- |
| fxp_destination | 0xa0 | 0x6ca4d71 | 0x58 |
| fxp_add | 0xa8 | 0x6ca4d7d | 0x60 |
| fxp_lshift | 0xc0 | 0x6ca4d89 | 0x68 |
| fxp_mul | 0xd8 | 0x6ca4d95 | 0x70 |
| fxp_rshift | 0xf0 | 0x6ca4da1 | 0x78 |

The source-selection packed type is thus exposed under the parent's name
`fxp_destination`. Preserve both names when tracing dataflow; neither name
alone establishes the physical direction of a data path. The four operation
objects have 24-byte spacing, consistent with the separately examined
`VectorUnitOp` object, but that consistency is not proof of serialization.

The inspector validates the exact field strings and the `lea rax,
[rdi+offset]` instruction bytes and records these offsets with the Debug
relocations in the static JSON artifact. Its optional disassembly includes
the parent pointer construction and the five named field calls. All
references use ELF virtual addresses translated through section mappings;
raw file offsets cannot be substituted for code addresses in this binary.

These are compiler object offsets. A serializer or complete byte-level
consumer still needs to establish the hardware SFR image layout. The crate
does not currently use these parent offsets to construct a full image.

## Unit-tag dispatch into arithmetic object slots

Source-location records provide another entry point when symbols are
stripped. Search file-backed ELF sections for the exact path strings
`crates/npu-isa/src/sfr/renegade/vector_arithmetic_unit.rs` and
`crates/npu-isa/src/sfr/renegade/sfr_impl.rs`. Find records containing each
virtual string pointer, its exact 64-bit length and 32-bit line/column
numbers; then resolve RIP-relative references to those records. For example,
`0x71e24e0` identifies arithmetic-unit line 152, column 22, and its reference
at `0x6c751a8` is in the error path of `[0x6c75040,0x6c751bf)`.

That function takes an internal unit tag in SIL, subtracts one, bounds-checks
against 17 and dispatches through `0x15a81e8`. Its successful branches copy
16 bytes from RDX and another eight from RDX+16 into a selected object slot
relative to RDI. The error path explicitly uses the 31-name formatter at
`0x6c7ad00` on the original tag, linking this dispatch to the named units.

| Unit tags | Named units | Destination object offsets |
| --- | --- | --- |
| 1–5 | LogicAnd, LogicOr, LogicXor, LogicLshift, LogicRshift | 0x28, 0x40, 0x58, 0x70, 0x88 |
| 6–9 | FxpAdd, FxpLshift, FxpMul, FxpRshift | 0xa8, 0xc0, 0xd8, 0xf0 |
| 16–18 | ClipAdd, ClipMax, ClipMin | 0x1d0, 0x1e8, 0x200 |

Tags 10–15 branch to the error path, as do tags outside 1–18. This does not
mean floating-point units are unsupported by the chip: this particular
24-byte slot setter does not handle them. The four fixed-point offsets
agree with the independently named parent Debug fields. The inspector
records every table target and validates the tail-word load/store pattern
before deriving its object offset. A null offset records the error branch.

This is an object setter, not the missing serializer. Its copies preserve
the input's full 24 bytes, including bytes not yet tied to wire fields, so
using it as proof of a packed hardware instruction would be incorrect.
The new mapping narrows the remaining trace to consumers of this populated
object rather than guessing correspondence between enum orders.

## Linking fixed-point units to mode tags

The slot setter has a relative relocation at `0x7241ea8`. Scanning decoded
RIP-relative indirect calls in `.text` finds calls at `0x1d66149`,
`0x1d66d0f` and `0x1d6716f`. The last caller constructs fixed-point unit
objects through `0x1d2ff20`, then passes the returned 24-byte object and a
separate unit tag to the slot setter. This links the previously distinct
unit-name and mode-conversion tables for four units:

| Named unit | Unit tag | Mode tag | Mode-tag assignment |
| --- | --- | --- | --- |
| FxpAdd | 6 | 9 | 0x1d670bb |
| FxpLshift | 7 | 10 | 0x1d670d1 |
| FxpMul | 8 | 11 | 0x1d670e8 |
| FxpRshift | 9 | 12 | 0x1d67111 |

The caller puts the mode tag in ESI and its payload in EDX before the call
at `0x1d67125`. The constructor preserves them in R15D and EBP at
`0x1d2ff30`–`0x1d2ff32`. At `0x1d3018d` it passes their low bytes as EDI/ESI
to slot `0x72422e8`, the previously isolated converter. It rejects results
with any upper-nibble bit set, stores the low four bits in an eight-byte
word and initializes the next 16 bytes to zero. Operand and predicate
construction follows before the result reaches the parent slot setter.
The conversion function is identity for these four mode tags.

The respective caller payload expressions, with byte arithmetic, are
`1 + ((a << 1) | b)`, `2 - a`, `1 + a`, and a comparison-based map
`a=0 -> 2, a=1 -> 1, a=2 -> 3` (other byte values also select 1 in that
branch). Here `a` and `b` denote bytes read at RBP-1 and RBP in the caller;
their high-level meanings and valid domains have not yet been established.
These expressions are evidence for subsequent flag tracing, not a semantic
API for add/subtract/saturation. In particular, the identity conversion does
not imply that the unit tag itself is the hardware arithmetic mode.

The inspector pins the four immediate assignments and records their
mode/unit links. Its disassembly ranges include the caller and the
constructor's converter call and four-bit store. This resolves part of the
arithmetic-mode correspondence; complete serialized SFR placement and native
inference remain unverified.

## Lowered fixed-point input records

The public `furiosa-opt-std/src/engine/vector/op/mod.rs` defines eleven
`FxpBinaryOp` variants and groups them into the four fixed-point ALUs. That
source mapping is insufficient to assign hardware mode values: the binary
caller examined above consumes a different, already-lowered representation.
At `0x1d66194` it multiplies the record count by `0x4c`; the input records
begin at parent input offset `0x544`. RBP points two bytes into the current
record. The byte at RBP-2 indexes the four-entry jump table at `0x136e528`:

| Record tag | Target | Unit selected downstream |
| --- | --- | --- |
| 0 | 0x1d670a3 | FxpAdd |
| 1 | 0x1d670bf | FxpLshift |
| 2 | 0x1d670d5 | FxpMul |
| 3 | 0x1d670ec | FxpRshift |

Thus the previously described payload bytes `a` and `b` are record offsets
1 and 2. The constructor receives a pointer four bytes into the record.
This fixes their location but does not identify their semantic names.
The static inspector records the four branch targets and includes the
record addressing instructions in optional disassembly. The public enum's
ordering must not be substituted for this lowered record's flags.

After population, the parent arithmetic object at stack offset `0x178`
passes to `0x1d64760` at call site `0x1d66fa1`, then as RSI to `0x1d641f0`
at `0x1d66fdc`. The latter accesses its indexer region at object offset
`0x218`; it is not yet established as the final serializer. These consumer
addresses identify the next dataflow boundary without claiming that the
remaining wire-image path has been recovered.

## Add/subtract and saturation semantics

The named-field serialization code for `FxpNode` at `0x2c18360` indexes a
variant table at `0x13f9e78`. Its Add branch at `0x2c18385` names the type
`FxpNode` and variant `Add`. It passes object offset 1 as the `mode` field
to `0x2bdc1d0` at `0x2c18408`. That helper names `FxpAddMode`: at
`0x2bdc22b` it reads the tag byte, selecting the three-byte string `Add`
at `0x13fa1dc` for zero, or `Sub` at `0x13fa581` for nonzero.
The parent names `saturated` at `0x2c18416` and reads object offset 2 at
`0x2c18497`. Its argument data begins at offset 4, matching the lowered
record consumer. The four-variant node layout and matching mode/payload
positions identify the semantics of the lowered Add record's two bytes.

Combined with the caller formula and mode-tag-9 identity conversion, valid
Add/Sub and boolean saturation inputs give native mode codes Add=1,
saturating Add=2, Subtract=3 and saturating Subtract=4. `FxpAddMode::apply`
sets these codes in the mode word's low four bits and preserves every other
bit. It is only valid for the fixed-point add unit; it does not select or
schedule that unit or construct a complete SFR image.

The isolated FXP verifier additionally maps the exact caller fragment
`[0x1d670a3,0x1d670bd)` and checks all four valid input combinations.
Each must produce the expected mode payload in AL, mode tag 9 in CL, and
unit tag 6 in its stack output, reaching the exact stop address within
32 instructions. Trap-filled code pages and an escape hook bound execution;
no compiler pipeline or host callback runs. These four results accompany
the 960 source-decoder cases in `reference/rngd-fxp-sources.json`.
The previously isolated mode converter independently covers these payloads
for tag 9. The Rust test checks all four named modes on a word containing
predicates and reserved bits. Native arithmetic evaluation remains untested.

The consumer at `0x1d64760`, previously a serializer candidate, changes the
parent's reduce-mode region at offsets `0x180` and above, including bit 0
at `0x180`. Its direct writes establish that it is another configuration
step, not evidence of the final hardware image serialization.

## Multiply mode semantics

The same named `FxpNode` serializer maps tag 2 through table `0x13f9e78`
to `0x2c184fe`, naming the variant `Mul` from `0x13fa4b2`. It passes node
offset 1 to helper `0x2bdc340` at call site `0x2c18584`. That helper reads
the byte at `0x2bdc39b`, selects `Fixedpoint` (address `0x13fa58e`, length
10) for zero and `Integer` (address `0x13fa598`, length 7) for one, and names
the enum `FxpMulMode` from `0x13fa584`. These are the same record tag and
payload position consumed by the recovered multiply lowering branch.

The branch `[0x1d670d5,0x1d670ea)` adds one to the input tag, supplies mode
tag 11 and unit tag 8. The previously checked converter is identity for
mode tag 11. Native mode codes are therefore Fixedpoint=1 and Integer=2.
`FxpMulMode::apply` writes the low four bits of the multiply unit's mode
word, preserving all other bits. It does not specify fixed-point scaling,
rounding, scheduling or a complete hardware program.

The isolated FXP verifier runs this exact multiply branch for both valid
tags with the same trap-filled code page, guarded instruction range,
private stack and read-only input arrangement used for the add branch. It
checks both tags, the output payload and the stop address, with no vendor
compiler pipeline or host callback. Both cases pass and are recorded under
`multiply_mode_cases` in `reference/rngd-fxp-sources.json`. The Rust test
checks both named codes with all unrelated predicate/reserved fields set
to a mixed pattern. The Linux QEMU suite includes that test in both feature
configurations. Native multiply evaluation remains unverified.

## Shift flag identification

The named `FxpNode` serializer's left-shift branch at `0x2c1866a`
names variant 1 using six bytes at `0x13fa155`. It names the field
`saturated` at `0x2c186d8`, reads node byte 1 at `0x2c1875c`, and passes
arguments beginning at node offset 4. This matches lowered record tag 1
and the flag byte consumed by `[0x1d670bf,0x1d670d5)`. That lowering branch
computes `2 - saturated`, sends mode tag 10 and unit tag 7. The recovered
converter is identity for mode tag 10, establishing non-saturating left
shift mode 2 and saturating left shift mode 1. This identifies the mode
codes, not shift-count handling or arithmetic execution.

The right-shift branch starts at `0x2c185b4`. It passes node offset 1 to
`0x2bdc5f0`, which calls `0x2c192c0`. That nested serializer distinguishes
input byte 2 as `Logical`, while bytes 0 and 1 belong to `Arithmetic` with
a nested payload. At `0x2c1937a` that serializer names the eight-byte field `rounding`
from address `0x16270f8`; at `0x2c193f1` it passes the original input byte
as the field value. Thus byte 0 is Arithmetic with rounding=false, byte 1
is Arithmetic with rounding=true, and byte 2 is Logical. Combining this
with the established lowering map 0 -> 2, 1 -> 1, 2 -> 3 gives native
Arithmetic=2, ArithmeticRounded=1 and Logical=3.

`FxpLeftShiftMode` and `FxpRightShiftMode` patch only the low mode nibble
of the corresponding unit's word. Their names identify the recovered
mode selection, not the exact numerical tie-breaking behavior of rounded
arithmetic, shift-count masking, or a complete executable SFR program.

The isolated FXP verifier additionally runs `[0x1d670bf,0x1d670d3)` for
both left-shift flag values and `[0x1d670ec,0x1d67113)` for all three
right-shift tags. The same guarded, trap-filled code page and private
stack/input arrangement bounds these fragments. All five cases reach
the expected stop address and yield the expected mode payload, mode tag
and unit tag. Results are recorded under `shift_mode_cases`. The Rust
encoding test checks all five modes on a mixed predicate/reserved word;
both Linux QEMU feature configurations include it. Hardware shift
execution remains unverified.

## Arithmetic object copy boundary

The lowering function stages its completed arithmetic object from stack
`+0x178` into stack `+0x500`. It loads the first eight bytes separately at
`0x1d67005`, then copies `0x2f0` bytes starting at `+0x180` into `+0x508`
at call site `0x1d67022`. At `0x1d6677c` it selects a destination `R14+0x68`,
then copies `0x2f8` bytes from stack `+0x500` at call site `0x1d66790`.
The following output fields begin at `R14+0x360`, exactly after this copy.

Both calls use slot `0x72468a8`. Its `.rela.dyn` entry is
`R_X86_64_GLOB_DAT` (6), symbol index 945, and resolves through `.dynsym`
and its linked string table to `memcpy`. This was checked separately from
the relative relocations used for internal functions. The inspector now
validates this relocation type/name and includes the two copy ranges in
optional disassembly.

The arithmetic object's observed copy extent is therefore `0x2f8` bytes,
and it occupies `+0x68` through `+0x35f` in this particular result object.
These copies preserve internal representation, including any padding;
they do not prove a wire layout. The next trace must follow consumers of
this result rather than treating the first observed memcpy as hardware
serialization. No crate SFR image size or transport payload is derived
from this object-copy extent alone.

## Caller aggregate boundary

The lowering entry `0x1d65740` is reached through relative relocation
`0x7233458`. Its indirect caller at `0x1d51339` receives the result in
stack storage beginning at `+0x458`. The caller copies `0x358` bytes from
result offset 8 (stack `+0x460`) into stack `+0xa00`, then moves its last
`0x2f8` bytes (from `+0xa60`) to `+0xf90`. This agrees with the previously
established arithmetic block at result offset `+0x68`.

At `0x1d51b3f`–`0x1d51b57`, the caller copies those `0x2f8` bytes into
stack `+0xc30`. Relative to the new aggregate at `+0xa00`, the arithmetic
block starts at `+0x230`. The aggregate's observed copy size at
`0x1d51fd2` is `0x528`; `0x230 + 0x2f8` is exactly `0x528`.

Before that final copy, the caller dispatches through helpers at slots
`0x72424c0`, `0x72424c8`, and `0x72424d0`, resolving respectively to
`0x6c9f370`, `0x6c9f400`, and `0x6c9f4a0`. The first helper reads the
aggregate's existing fields and writes one computed byte at offset
`0x80`. It is a configuration update, not a byte-stream writer. The
inspector records this relocation chain and the caller copy ranges.

These observations identify a larger in-memory configuration aggregate
and the arithmetic block within it. Neither its size nor its apparent
packed subfields proves that the entire object is the hardware wire
image. Final consumer/serialization tracing remains necessary.

## Aggregate return extent and function boundary

The `.eh_frame` FDE containing call site `0x1d51339` covers
`[0x1d50540,0x1d525a4)`. Recovering this range from unwind metadata avoids
assuming a function starts at a nearby instruction or padding boundary.
The entry is referenced by relative relocation `0x7233448`; it is the
next call-chain target after `0x7233458`.

After copying the `0x528`-byte configuration into stack `+0x458`, this
function copies three 32-byte values from stack `+0x1a0`, `+0x1c0` and
`+0x1e0` into `+0x980`, `+0x9a0` and `+0x9c0`. Since
`0x458 + 0x528 = 0x980`, they form a contiguous `0x60`-byte tail. At
`0x1d52016` it sets the memcpy length to `0x588`, loads the original output
pointer from stack `+8` and copies this aggregate plus tail to the caller.
This distinguishes the configuration extent from its larger return value;
the additional bytes must not be mistaken for arithmetic SFR fields.
The inspector records the entry relocation and return-copy instructions.

The tail's element meanings and the final hardware serialization remain
unresolved. This return copy still transfers an internal representation;
no native-inference claim follows from its size or contiguity.

## Aggregate callers and indirect-reference reproduction

Two indirect calls through `0x7233448` occur at `0x1d4f14e` and
`0x1d50139`. The latter receives the `0x588`-byte return in stack `+0x288`,
separates the first eight bytes, and copies the remaining `0x520` bytes
of the configuration into temporary storage at `+0xa68`. It tests the
word at return offset `+0x528` against all ones before using the result.
On the examined successful branch, it writes a wrapper tag of 1 at RBX,
another zero tag at RBX+`0x530`, the configuration's first word at `+0x538`,
then its `0x520` remaining bytes at `+0x540`. The return tail begins at
wrapper offset `+0xa60`. This is another tagged internal aggregate; the
copy sequence does not establish that wrapper tags are hardware bytes.

The static inspector now emits `indirect_call_or_jump_candidates` for its
tracked relocation slots. It scans `.text` for RIP-relative `FF /2` and
`FF /4` encodings using the section's virtual address, then computes the
referenced slot. As with its LEA scan, these are candidates until checked
against instruction boundaries in disassembly. The two aggregate call
sites and the examined wrapper stores have been checked this way. This
makes the call-chain search reproducible without repeatedly searching
raw file offsets or silently treating candidate matches as decoded code.

The `.eh_frame` entry containing both aggregate caller sites identifies
`[0x1d4eed0,0x1d5053d)` as the enclosing function. Its relative relocation
is `0x72333f8`, with a RIP-relative indirect call at `0x1d317bb`.
Disassembly confirms that instruction boundary and the following stack
restoration. The inspector records this verified call range.


## Wrapper forwarding consumer

The caller at `0x1d317bb` receives the tagged object in stack `+0x1de0`.
It reads its first two words separately, tests the first against all ones,
and copies the following `0xa50` bytes from `+0x1df0` to `+0x45a0`.
It splits that copied body into `0x520` bytes at `+0x4ff8` and `0x530`
bytes at `+0x5518`, preserving the two configuration regions of the wrapper.
At `0x1d3215e`–`0x1d3219f`, those regions are copied to output offsets
`+0x10` and `+0x530`; the first two words are stored at offsets 0 and 8.
Thus the observed path forwards the wrapper representation. It does not
by itself establish a new serialized instruction format or DMA payload.

The inspector's bounded disassembly includes the confirmed indirect call,
its first body copy and the output copy sequence. Function ranges are
obtained from ELF `.eh_frame` FDE initial-location/address-range pairs;
these can be cached for the pinned binary to avoid reparsing the full
unwind table for each successive caller. Unwind ranges identify code
boundaries, not function names or hardware semantics.

## Forwarder callers and excluded adjustment helper

Direct calls to `0x1d30ad0` are confirmed at `0x1d309a5`, `0x1f92b94`
and `0x1fb73be`. Their enclosing unwind ranges are respectively
`[0x1d308f0,0x1d30ac5)`, `[0x1f925e0,0x1f930ce)` and
`[0x1fb72c0,0x1fb794c)`. The first caller extracts two `0x530`-byte
regions and returns their contiguous `0xa60` bytes through memcpy at
`0x1d30a7a`. This again preserves internal objects; it does not establish
a hardware packet boundary.

The third caller passes the reconstructed first object to `0x1fb3790`
at `0x1fb756f`. That helper checks its third argument against one, obtains
a correction value, and extracts an existing 22-bit value from object
bytes 12–14. It adds the correction, checks overflow and range, then
stores the low 16 bits at offset 12 and the next six bits at offset 14,
preserving that byte's upper two bits. The bounded disassembly at
`[0x1fb3823,0x1fb387e)` exposes this read/modify/write behavior. It is an
in-object adjustment, not an output-stream serializer. The field's
semantic name is not assigned solely from its width or position.

The inspector includes these return-copy and adjustment ranges so the
excluded serialization candidates remain reviewable. Tracing must
continue through callers consuming the preserved configuration objects.

## Configuration byte slices and memory-load argument

The consumer at `0x1fb764f` calls `0x192a770` with the reconstructed
`0x528`-byte configuration. This function copies it to stack `+0x260`,
queries the subobject at `+0x3c0`, and passes that query result to the
slice helper through relocation `0x72424a0` at `0x192a869`. That relocation
resolves to `0x6c9ed40`. Its input descriptor is `(configuration pointer,
length, chunk size)`: length is `0x160` when EDX is zero and `0x528`
otherwise, while chunk size is always `0x528`. The called collector at
`0x6ca6e00` returns pointer/length pairs; its loop at `0x6ca6f30` advances
the pointer by the minimum of remaining length and chunk size without
transforming the source bytes. Each examined case therefore produces one
slice referencing the original configuration.

At `0x192a8f8` the consumer copies each slice into an allocated buffer.
It passes that buffer to `0x18d93e0` at `0x192a95e`, with SFR offset
`0x1000 | ((flag != 0) << 11)`. The loop increments this offset by `0x528`.
This is direct evidence that this consumer uses the configuration's raw
byte representation, including its arithmetic region on the full-length
branch. It does not establish valid values for all configuration fields,
the meaning of the selector query, or a complete executable image.

The load helper rejects a byte length that is not divisible by eight
(`0x18d941d`) or exceeds `0x7f8` (`0x18d9474`). It initializes an eight-byte
argument to zero, stores `byte_len / 8` in byte 3, adds `0xff0000` to the
supplied SFR offset with overflow/range checks, and stores the resulting
32-bit address in bytes 4–7. Its formatter is reached through relocation
`0x7242198`, resolving to `0x6c7ef60`. The formatter names the object
`LoadSfrFromMemoryArg` (20 bytes at `0x15a9930`), reads bytes 0–2 as
`address`, byte 3 as `size`, and bytes 4–7 as `sfr_address`. These labels
and loads establish the field widths independently of the construction.
The source address's relocation and addressing units are not inferred
from the C-expression formatting that follows this construction.

`rngd::sfr::LoadFromMemory` implements these raw field widths and the
observed unrelocated configuration argument construction. It does not
turn a host pointer into the 24-bit address field. In particular, a zero
source field is an unrelocated argument, not a runnable DMA command.

Reproduce the bounded fragment check using the pinned ELF and the same
Unicorn/pyelftools environment described above:

```sh
python hack/polytime/furiosa-npu/verify-rngd-sfr-fragments.py /path/to/furiosa-opt-driver
```

The script checks five selector values and 30 aligned length/offset
combinations. It executes only `[0x6c9ed40,0x6c9ed70)` and
`[0x18d946b,0x18d94d0)`, stopping before the external collector call or
argument formatting. Executable pages are otherwise filled with traps;
a code hook enforces the bounds and each case has a 32-instruction limit.
The independent formula is compared against the actual stack bytes.
`tests/reference/rngd-sfr-fragments.json` records the resulting descriptors
and words. This validates the extracted fragment behavior, not the
allocator, relocation, compiler pipeline or native NPU inference.

## SFR opcode and source-expression boundary

The configuration load helper passes ESI=`0x08000000` to `0x18dc460`
at `0x18d9623`. The opcode formatter at `0x1971860` rotates that 32-bit
value left by seven, obtaining index 4, then indexes the length table at
`0x13511d0` and the relocated pointer table at `0x6f95e10`. Entry 4 is the
17-byte string `LoadSfrFromMemory` at `0x135100d`. Cross-check entries 17
and 22 are `Wait` and `DmaWide`, consistent with the previously recovered
TUC opcode positions. The inspector records these three verified names;
it does not infer all other table entries or operand register selection.

`0x18dc460` passes the opcode and the argument-expression object through
relocation `0x7233850` at `0x18dc564`, resolving to `0x1f99040`. That
function constructs a field named `opcode` and formats the supplied integer.
This is a code-generation representation, not a write to a mapped hardware
command ring. In the argument expression, the zero-source argument word
is ORed with a C pointer cast referencing a named buffer. The buffer-name
helper, relocation `0x7232940` to `0x1924350`, formats a name from its
prefix and context value before looking up or inserting the buffer via
`0x1f2f700`. Its return is a cloned string representation.

Consequently this path establishes the memory-load opcode and the raw
configuration bytes, but does not yet establish a standalone binary source
relocation. The next required boundary is the generated buffer's address
assignment and the instruction argument's consumption. No C compilation or
vendor compiler pipeline was executed to obtain these facts. The static
inspector includes the named-buffer entry, opcode formatter, constant call
site and expression-builder call as bounded disassembly ranges.

## Embedded AArch64 TUC runtime

The same pinned driver contains a System V archive at file range
`[0x1382217,0x138863f)`. Locate its `!<arch>\n` signature, parse each
60-byte member header, validate the trailing `` `\n `` marker, and advance
by the decimal member size rounded up to an even number of bytes. Resolve
GNU `/decimal` names through the `//` string-table member. This yields
three AArch64 relocatable ELF objects: `03e7a3a1f2d70988-builtin.o`,
`03e7a3a1f2d70988-printf.o` and `03e7a3a1f2d70988-tuc.o`.

Unlike the enclosing driver, these objects retain symbol tables. The TUC
object exports `tuc_push` at text offset `0x13f0`, `tuc_alloc_registers`
at `0x11b0`, `tuc_reserve_resources` at `0xf20`, `tuc_sync_tail` at
`0x1114` and `tuc_wait` at `0x1550`. These offsets are relative to the
object's `.text`, not driver virtual addresses. Relocations must be
resolved before interpreting calls outside a self-contained fragment.

The `tuc_push` fast path reads software tail from `0xff108` and head from
`0xff100`. It takes the fast path when the 32-bit tail-minus-head value
is at most `0x3d`. At text offset `0x1440`, it writes the input command
word to `0x0c000100 + 4 * (tail & 63)`. It increments the 64-bit software
tail, then writes its low six bits as a 64-bit value to `0x0c000028`.
This confirms the embedded header's queue addresses and 64-entry indexing
with actual AArch64 stores. It does not justify treating all 64 slots as
available: the fast-path threshold reserves space. After submission, a
separate difference against software state at `0xff158` exceeding 15
branches into `commit_block_inner`; queue pressure takes another slow path.
Neither slow path is modeled by this disassembly result.

Reproduce the archive identification, object digests, exported symbols and
bounded fast-path disassembly with:

```sh
python hack/polytime/furiosa-npu/inspect-rngd-runtime.py /path/to/furiosa-opt-driver --disassemble
```

The script uses pyelftools and Capstone, verifies the pinned input digest,
archive extents, member lengths and AArch64 relocatable object type, and
never loads or executes the objects. Its output is recorded in
`tests/reference/rngd-runtime-analysis.json`. No archive object is linked
into `polytime-machine-npu`; this evidence is for an independent runtime
implementation and device-model validation.

### AArch64 queue-write fragment verification

`hack/polytime/furiosa-npu/verify-rngd-tuc-push.py` accepts the extracted `tuc.o`, whose
SHA256 is `f158fbbd7df7e197ed6e5d72ff5229e7cbded488616fd16497c68af67db42e2b`.
Extract the archive range identified above and use `ar x` to obtain that
member, then run the script in the Unicorn/pyelftools environment. Only
text offsets `[0x13f0,0x1488)` are installed as executable instructions;
the rest of the code page contains AArch64 BRK instructions. A code hook
rejects escape from the fragment. The mapped software state, stack and
MMIO page belong solely to the emulator; no host device is accessed.

The 96 valid cases cover queue depths 0, 1 and 61 where consistent with the
chosen tail, wraparound at slots 63 and 127, and crossing the 32-bit tail
boundary. Four input command words include the recovered SFR, WAIT and
DMA encodings and all-one bits. A memory-write hook compares the exact
address, width, value and order of all three non-stack writes against an
independent formula. It also rejects other non-stack writes. Return address
and stack restoration are checked with a 64-instruction execution budget.
The observed tail update remains 64-bit even though the initial depth
comparison subtracts the low 32 bits.

Two additional cases deliberately stop before excluded code. Depth 62
branches to `0x1488` before any queue or tail write. A post-submit distance
of 16 from the commit state branches to `0x1510` after all three writes.
These checks establish the branch boundaries, not the slow paths' behavior.
The results are recorded in `tests/reference/rngd-tuc-push.json`; they
validate AArch64 runtime submission behavior, not NPU instruction semantics
or inference. No vendor compiler pipeline is invoked.

### TUC register allocation

`tuc_alloc_registers` uses software head at `0xff110` and tail at
`0xff118`, separate from the command queue's counters. At text offset
`0x11f4`, it compares `head + 64` with `tail + requested_count`. If space
is available and the signed count is positive, the loop at `0x1210`
loads the 64-bit tail, writes tail+1 back, then writes the old tail's low
six bits as a 32-bit register number to the caller's output array. A
nonpositive count bypasses that loop; this is observed implementation
behavior, not authorization to accept negative counts in an independent
public allocator. Overflow behavior is not generalized from ordinary
valid states.

The TUC fragment verifier also executes `[0x11b0,0x1248)` with independent
code/write guards and a 1024-instruction budget. Thirty-five valid cases
cover counts 0, 1, 4, 63 and 64, slot wraparound and the 32-bit counter
boundary. Each case checks the interleaved tail/output writes and stack
restoration. A full-pool case with head 0, tail 64 and request 1 stops at
`0x1248` before any non-stack write. Results are under `allocation` in
`rngd-tuc-push.json`; the runtime inspector includes the bounded allocator
disassembly. These facts establish allocation indices and state updates,
but not lifetime release, waiting behavior or complete SFR instruction
operand construction.

### Deferred register release through completion blocks

The exported `tuc_free_register` at `0x1390` increments the 64-bit value
at `0xff160`. `tuc_free_registers` at `0x13b0` adds its signed 32-bit input
to that same value. Neither function writes the allocatable pool head at
`0xff110`. The embedded header names this intervening field
`num_tuc_registers_to_be_freed`; its neighboring committed-head fields
match the offsets used by the following code. Thus calling a free helper
alone does not permit immediate reuse of the allocated register.

Within `commit_block_inner`, `[0x6b8,0x70c)` selects block slot
`block_tail & 63` with 32-byte stride at `0xfc000`. It stores the command
queue tail as a 32-bit completion index at block offset 0, the pending
register release count at offset 8 and the DMA descriptor release count
at offset 16. It also increments committed register and descriptor head
counters at `0xff170` and `0xff178`. At `0x800` and `0x804` the pending
counts at `0xff160` and `0xff168` are cleared. These are completion records;
they are not updates to the allocatable head.

The interrupt handler at `0x2a0` selects the block indexed by the software
block head at `0xff120`. Instructions `0x2d0`–`0x2d8` add that block's
register release count to `0xff110`. The following instructions do the
same for the descriptor head at `0xff148`. This establishes the deferred
release sequence: accumulate pending releases, record them in a committed
block, then advance the reusable head while handling that block. It does
not independently prove the interrupt delivery or completion ordering
required before entering the handler.

The runtime inspector records these four bounded code ranges under
`deferred_release_ranges`. This is static evidence from the pinned object;
the existing allocation and submission fragment tests do not execute the
commit or interrupt paths. An independent implementation must preserve
this distinction rather than releasing registers at submission time.

### Completion interrupt publication

At `commit_block_inner` offsets `0x7e4`–`0x7f0`, the runtime constructs
opcode 18 in bits 25–31 with all other command bits zero. The independent
opcode-name table at index 18 names this `Interrupt`. The crate's
`tuc::interrupt()` emits exactly this word; it does not construct the
completion block needed by the handler.

After resetting the pending release counts, the ordinary path writes the
interrupt word into the TUC queue at `0x838`. Unlike the previously tested
`tuc_push` fast path, this path computes the next software tail with a
32-bit ADD at `0x840`, then stores its zero-extended result as 64 bits.
An implementation must not infer a uniform 64-bit rollover rule from the
fast-path tests. At `0x84c`–`0x858`, the runtime compares command-batch
head and tail. With no queued batch, `[0x91c,0x930)` writes the low six
bits of the new tail to `0x0c000028`. With a queued batch, it updates the
last batch's completion index instead. The software block tail increments
at `0x898` after this publication branch.

The inspector records both publication ranges and the opcode-name entry.
The TUC encoding test checks the independent literal bytes `00 00 00 24`.
Interrupt arrival, handler invocation and the queued-batch path remain
unverified execution boundaries; this encoding alone is not an end-to-end
completion test.

### Commit-to-handler state transition check

`hack/polytime/furiosa-npu/verify-rngd-completion.py` executes the ordinary no-batch,
no-core-command commit path and then explicitly invokes the corresponding
interrupt-handler path. It uses the pinned `tuc.o` digest and copies only
the listed COMMIT/HANDLER ranges into a trap-filled executable page. A
phase-specific code hook rejects all other branches. No relocatable calls
or table references occur on these selected paths. Write hooks restrict
non-stack writes to the modeled shared-state, block and MMIO pages.
Each phase must return with its stack restored within 256 instructions.

Twelve cases combine command tails 0, 63, 64 and `0xffffffff` with block
indices 0, 63 and 64. Four pending register releases and two descriptor
releases are committed. The check confirms that block metadata precedes
MMIO publication, pending counts become zero, committed counters advance,
and reusable heads remain unchanged until handler invocation. After the
handler runs, reusable heads advance by the recorded counts, the block
head advances by one and the lazy command head becomes the completion
index plus one. The `0xffffffff` case confirms the observed 32-bit wrap
on this commit/handler path without assuming the same rule for `tuc_push`.

Reproduce with the extracted object:

```sh
python hack/polytime/furiosa-npu/verify-rngd-completion.py /path/to/03e7a3a1f2d70988-tuc.o
```

`tests/reference/rngd-completion.json` records both phases' non-stack
writes. Interrupt delivery is explicitly simulated by calling the handler
after commit returns. Thus this is evidence for software state transitions,
not hardware interrupt timing, arithmetic completion, the batch path or
native inference. No compiler pipeline or physical device is involved.

## Generated single-operand register command

An additional embedded C fragment contains `register_op_1`, before the
previously extracted PE/TUC headers. Find the exact function declaration
`static inline __attribute__((always_inline)) uint64_t register_op_1(`
and stop before the corresponding `register_op_2` declaration. This
function initializes `command.raw` from the supplied raw command, allocates
one reserved register with `tuc_alloc_and_free_reserved_registers`, assigns
that register number to `command.op.operand0`, writes the 64-bit argument
to `TUC_GENERAL_REGISTERS[regs[0]]`, and writes the resulting command word
to the queue at `tail % TUC_COMMAND_QUEUE_SIZE`. It returns tail+1 without
publishing the MMIO queue tail itself. That publication is a separate
responsibility in this generated batch path.

The static inspector checks these assignment statements and records the
helper's file range and digest under `single_operand_helper`. In combination
with the recovered one-argument SFR construction and opcode 4, this gives
`(4 << 25) | (register << 19)` for a register-based memory SFR load.
`tuc::load_sfr_from_memory` emits that word and rejects register indices
outside 0–63. The test covers indices 0, 63 and the rejected boundary 64.
This does not resolve the source address inside the argument or prove that
all configuration fields describe a valid tensor program.

### Reserved allocation precondition

The generated `register_op_1` helper uses
`tuc_alloc_and_free_reserved_registers`, text `[0x1690,0x16e0)`, rather
than the general allocator. This function performs no capacity check.
For each positive-count element it increments the 64-bit register tail
and returns the old tail modulo 64, then adds the signed requested count
to pending releases at `0xff160`. The fragment verifier checks 35 cases
under `reserved_allocation`, using a nonzero initial pending-release
count and verifying every tail, output and pending-count write. This
confirms the accounting operation; it does not make an unreserved call
safe or justify negative counts in the independent API.

The prerequisite `tuc_reserve_resources` entry at `0xf20` first calls
local text offset zero (`try_clear_command_batch_queue`). Its capacity
check at `[0xf40,0xfa4)` compares requested-plus-outstanding register and
DMA descriptor counts against 64 each, and the 32-bit requested-plus-
outstanding command count against 62. The successful branch at
`0x10c8` returns the current software command tail without incrementing
these counters. Thus reservation checks availability before generated
helpers consume resources; the helper itself does not reserve capacity.
The waiting/commit branches and interactions with queued command batches
remain separate execution requirements. The inspector includes the
reserved allocator, capacity-check and successful-return ranges.

### Generated batch tail synchronization

`tuc_sync_tail` at `0x1114` first zero-extends its 32-bit argument and
stores it as the software command tail at `0xff108`. It compares command
batch head/tail at `0xffea0`/`0xffea4`. With no batch, it writes the new
tail modulo 64 to MMIO `0x0c000028`. Otherwise it writes the 32-bit tail
to the final batch record at `0xffd98 + 8 * ((batch_tail - 1) & 31)` and
does not publish MMIO. It then tests the distance from the last interrupt
index; values above 15 enter `commit_block_inner`.

The completion verifier includes two bounded sync ranges, excluding that
commit call. Sixteen cases cover tails 0, 63, 64 and `0xffffffff`, with
batch tails 0, 1, 32 and 33. Each case checks the exact two non-stack
writes and their order, including batch record wraparound. Last interrupt
index is set equal to the new tail so these cases exercise only the sync
branches. Results appear under `tail_sync_cases` in `rngd-completion.json`.
These checks establish when publication is deferred; they do not execute
the batch-unblocking logic or demonstrate NPU inference completion.

### Batch-unblocking conditions

Local text `[0,0x1d4)` implements `try_clear_command_batch_queue`. Empty
batch head/tail returns immediately. Otherwise the function examines the
one-byte blocker at batch record offset 4, where the record starts at
`0xffd98 + 8 * (batch_head & 31)`. Wait operands come from an independent
128-entry ring at `0xff998`, indexed by the wait-register head at
`0xffe98`.

Blocker 3 consumes one operand: a target compared with the shared value
at `0xfc808`, using an unsigned comparison. Blocker 4 consumes two:
a pointer and a threshold, requiring the pointed-to value to reach that
threshold. Blocker 5 consumes four: three pointers and one threshold;
each nonzero pointer must refer to a value at least equal to the threshold.
Zero pointers are skipped only on this three-pointer branch. If a required
value has not reached the target, the function returns without publishing
that batch. These are observed numeric blocker branches, not inferred
instruction opcodes.

Once ready, the wait-register head advances by 1, 2 or 4. These increments
come from the first three u32 entries of `.rodata`; the ADRP/ADD at offsets
`0x1c`/`0x24` carry AArch64 relocations 275/277 to that section, both with
addend zero. The object bytes alone must not be executed as though those
relocations already named a valid table address. After updating wait state,
the function publishes the batch completion index modulo 64 to MMIO tail,
increments the 32-bit batch head and examines the next batch. Other blocker
values on the examined default branch consume no wait operands.

The runtime inspector records the full bounded unblocking disassembly and
the table bytes. This is static evidence; the completion verifier's simulated
interrupt boundary and tail-sync tests do not execute these dereferences or
establish the provenance and visibility of the producer values.

### Relocated batch-unblocking execution check

`hack/polytime/furiosa-npu/verify-rngd-batch-unblock.py` executes the pinned function
`[0,0x1d4)` after validating its two `.rela.text` entries against types
275 and 277, `.rodata` section symbol and zero addends. It maps `.rodata`
at emulator address `0x2000`, changes the ADRP encoding to select that
page and verifies that the ADD's zero offset already matches. All other
function bytes remain unchanged. The rest of the executable page traps;
a code hook enforces the function boundary. The table and synthetic
producer pages are read-only to emulated code. A write hook permits only
the three expected publication/state addresses.

Thirty-six cases combine blocker 3, 4 or 5; a value below or equal to the
threshold; batch heads 0, 31 or 32; and wait heads 0 or 127. This covers
both batch and operand-ring wrapping. The three-pointer case includes a
null middle pointer and a ready third pointer, while the first producer
controls readiness. Pending cases must return with no writes. Ready cases
must write the incremented wait head, MMIO tail and incremented batch head
in that order. Each invocation has a 256-instruction budget.

Run with the extracted `tuc.o` as the sole argument. The result is recorded
in `tests/reference/rngd-batch-unblock.json`. Producer values are synthetic;
passing establishes the relocated software branch and publication behavior,
not cache visibility, producer execution, hardware completion or NPU
inference. No compiler pipeline or physical device is used.

## Tensor execution command identification

Opcode-name entry 16 is `ExecuteTensorUnit`, pointing to the 17-byte
string at `0x1351063`. This identifies the execution command but does
not by itself establish its remaining 25 bits. A formatter branch at
`[0x196fa33,0x196fa9d)` names three fields: `context` (7 bytes at
`0x1351074`), `main_context_id` (15 bytes at `0x135107b`) and
`subunit_bitmap` (14 bytes at `0x135108a`). It passes object addresses
`+1`, `+2` and `+4` respectively to their formatters. These are internal
object offsets, not established TUC bit positions.

The static inspector records the opcode name and this bounded formatter
branch. An immediate-value search for `0x20000000` alone also finds lock
state code, demonstrating why a matching integer is insufficient evidence
for an execution-command constructor. The conversion evidence below establishes the command word separately
from this formatter; the formatter alone cannot establish the bit layout.

The instruction-object formatter begins at `0x196f9c0`: it loads the
first byte as an internal tag and dispatches through signed relative
entries at `0x134ef4c`. Entry 11 resolves to the verified
`ExecuteTensorUnit` field branch at `0x196fa33`. The inspector checks
that exact table entry and records `execute_tensor_unit_internal_tag: 11`.
This tag is distinct from hardware opcode 16 and must not be serialized
as though it were the opcode. Nearby constructors handling larger
code-generation objects and matches for the constant `0x20000000` include
allocation and lock code; they do not establish this tag's bit conversion.
The verified consumer below takes this eight-byte instruction representation
by value, rather than taking a pointer as the formatter does.

The inspector's `instruction_dispatch_candidates` narrows further tracing
within driver addresses `[0x1800000,0x1a00000)`. It searches for the observed
byte-load/RIP-relative-table/jump pattern, computes the table using virtual
addresses and retains candidates whose first twelve entries resolve into
`.text`. It reports entry 11 without assuming it has the same meaning in
other enums. These are explicitly unverified instruction-boundary candidates;
the known formatter at `0x196f9ce` serves as a positive check. For example,
the candidate at `0x19283f7` accesses a substantially larger object and does
not establish the small instruction object's execution conversion. Candidate
presence, valid target ranges and matching tag numbers are not sufficient
to assign a native bit layout.

### Execution field immediate widths

The execution formatter's field vtables provide type-width evidence:
relocation `0x6f959e0` resolves to `0x195b550`, which formats
`UnsignedImmediateValue1` (23 bytes at `0x1350e3f`) for `context`.
Relocation `0x6f95a00` resolves to `0x195b5b0`, naming
`UnsignedImmediateValue8` at `0x1350e6d` for `main_context_id`.
The bitmap's referenced-field formatter, relocation `0x6f95a20` to
`0x1bf66b0`, dereferences its argument and names
`UnsignedImmediateValue16` (24 bytes at `0x136207f`). These widths are
therefore 1, 8 and 16, respectively. The object offset `+4` must not be
interpreted as evidence of a 32-bit bitmap field.

The inspector verifies the three wrapper strings, resolves the vtable
relocations and includes their formatter code ranges. The sum of widths
matches 25 non-opcode bits, but that arithmetic does not establish which
field occupies the high or low bits. The conversion below provides the
required shift/store evidence.


### Verified execution-word serialization

The ELF unwind range `[0x6c80200,0x6c81582)` contains the instruction-word
serializer. It was located by searching all of `.text` for the known
six-bit-operand placement shift of 19 bits, then disassembling the enclosing
function. Restricting candidates to `[0x1800000,0x1a00000)` misses this
function. The serializer receives the eight-byte internal instruction in
RDI. It extracts bytes 1, 2, 3, 4 and 5 by shifting copies of RDI, saves the
input at stack offset `0x68`, and dispatches by its low-byte enum tag using
the signed-relative table at `0x15a9a10`. Entry 11 targets `0x6c8028e`.

The execution branch `[0x6c8028e,0x6c802bd)` masks input byte 1 to one bit
and shifts it left 24, shifts input byte 2 left 16, and combines input
bytes 4–5 into the low 16 bits. Its result is R13D and its bit width is
R14D=25. The common staging code shifts that result left `32 - width`,
writes a temporary u32, then shifts the loaded value right seven. Since
width=25, this preserves all 25 execution payload bits. The opcode loop
loads a string pointer from table `0x71e2ae8` indexed by the saved enum tag.
For tag 11, relative relocation at `0x71e2b40` resolves to `0x15a9b6b`, whose
seven bytes are `0010000`. The loop explicitly sets or clears bits 31 down
to 25 from those ASCII digits. Thus the complete word is:

```text
(16 << 25) | (context << 24) | (main_context_id << 16) | subunit_bitmap
```

`verify-rngd-execute-word.py` validates the pinned driver hash and the exact
dispatch target, relocation and opcode bytes. It executes the original
argument-extraction/dispatch and execution-packing fragments under Unicorn,
then the original opcode-insertion loop. Forty combinations cover both
contexts, IDs 0, 1, 60 and 255, and bitmaps 0, 1, 0x8000, 0xa55a and 0xffff.
All match the recovered formula. Instruction guards reject jumps outside
the identified fragments, and each stage has a finite instruction budget.
The allocation and output helpers are excluded: the script supplies the
intermediate temporary word established by the inspected shifts/stores.
It does not invoke a compiler pipeline or execute tensor operations.
Results are in `tests/reference/rngd-execute-word.json`.

`tuc::execute_tensor_unit` emits the four little-endian command bytes
without dependencies or allocation. Rust tests cover mixed-field values,
maximum fields and each bitmap bit. All four TUC integration tests pass
on the host and in a QEMU Linux guest with the new encoder. This establishes the execution command
encoding; valid SFR configuration, subunit selection, tensor arithmetic
and VM inference remain separate, unfinished requirements.


### Execution and DMA completion waits

The same serializer's dispatch table at `0x15a9a10` maps internal tag 12
to `0x6c8028e`, sharing the 25-bit field-packing branch with execution.
The formatter's tag-12 branch at `0x196fadf` identifies this variant as
`Wait` and names fields at offsets 1, 2 and 4 `context`, `exec_or_dma` and
`dma_id`. The strings are respectively at `0x1351074`, `0x1351098` and
`0x13510a3`; `Wait` is at `0x1625960`. The opcode-pointer relocation for
tag 12 resolves to seven ASCII bytes `0010001` at `0x15a9b72`, establishing
opcode 17 independently of the shared payload path.

The word is `(17 << 25) | (context << 24) | (exec_or_dma << 16) | dma_id`.
The embedded `run_tdma_and_wait` explicitly sets `command.raw = 1 << 16`
for DMA ID zero before setting opcode 17, confirming selector 1 for DMA.
`wait_tensor_unit(context)` sets selector 0 and the unused DMA ID to zero.
`wait_dma(tag)` uses selector 1 and rejects tags outside the runtime's
32 completion IDs; `wait_dma_zero()` retains the hardware-tested zero-tag
encoding. These APIs distinguish tensor completion from DMA completion.

The isolated serializer verifier accepts `--tag 12`. Its 40 raw-field
combinations pass and are recorded in `tests/reference/rngd-wait-word.json`.
Large selector/ID values in this fixture test the serializer's field widths;
they are not claimed to be valid device requests. The Rust API exposes only
the execution selector or a supported DMA tag. All five TUC integration
tests pass on the host and in QEMU Linux. No tensor execution or inference
is established by these completion-word checks.

### SFR pointer-expression evidence

The load-helper format record at `0x134f15d`, consumed at `0x18d95d1`,
contains the expression fragment ` | (uintptr_t)(uint8_t *)`. Its two
arguments are the previously constructed zero-source argument word and the
named buffer, as shown by stores at `0x18d9580`–`0x18d95b5`. This establishes
that this generated C path ORs a byte-pointer cast into the argument rather
than dividing the pointer by the SFR word size. It is not yet a hardware
verification of the chosen task buffer address, SFR mapping or configuration.


## Arithmetic block initialization

The lowering function calls `0x1d88310` with its arithmetic output buffer
at `0x1d65f5f` and `0x1d6600d`, before the per-operation setters. The
initializer occupies `[0x1d88310,0x1d88432)` and writes exactly `0x2f8`
bytes. Most stores clear the destination, but four eight-byte routing
words come from constant-return helpers:

| Arithmetic offset | Relocation slot | Helper | Default word |
| --- | --- | --- | --- |
| 0x20 | 0x7241ef8 | 0x6c79190 | 0x600000 |
| 0xa0 | 0x7241f40 | 0x6c79fb0 | 0x50000 |
| 0x108 | 0x7241f50 | 0x6c79190 | 0x600000 |
| 0x1c8 | 0x7241f48 | 0x6c7acf0 | 0x4000 |

Each helper consists of `mov eax, immediate; ret`. The initializer stores
the results at `0x1d88359`, `0x1d88374`, `0x1d88393` and `0x1d883ca`.
The last four-byte zero store at `0x1d88419` ends at offset `0x2f8`, agreeing
with the separately traced arithmetic copy extent. A fully zeroed buffer
therefore differs from the recovered default and must not replace it.

`verify-rngd-vector-default.py` checks the pinned driver SHA256, verifies
all four relative relocations and the exact constant-return leaf bytes,
and extracts only the initializer and its three distinct leaves. It builds
a small C test harness using the system C compiler; this compiler builds
only the x86 test harness, never NPU code or a model. The harness maps these
fragments at their original addresses, makes code read/execute and slots
read-only, and calls the initializer under `qemu-x86_64 -cpu max` with a
10-second process timeout. The vendor ELF is not loaded by a dynamic
loader, no ELF initialization executes, and no compiler pipeline runs.
Unicorn 2.1.4 rejected the initializer's 256-bit store at `0x1d88355`, so
QEMU executes the original AVX instructions without rewriting them.

The destination ends at a guard page. A protected page precedes the writable
allocation; all bytes before the destination are checked for preservation.
The harness repeats with poison bytes 0xa5 and 0x5a and requires identical
outputs, detecting unwritten destination bytes. The full 760-byte result
matches zeros plus the four words above; SHA256 is
`5d6482d0db272b37e99d5835aaf6d717901b236571739056a2d2b71097ff6e17`.
The JSON result and hexadecimal output are in
`tests/reference/rngd-vector-default.{json,hex}`. No extracted executable
bytes are stored in the repository.

`vector::arithmetic_defaults()` directly emits this default block. The
Rust test compares every byte to the independently obtained fixture.
All seven vector integration tests pass on the host and in a QEMU Linux
guest. The result initializes only the arithmetic region: addresses,
sequencing, operation selection and the remainder of the 0x528-byte SFR
configuration still require construction. The x86 initializer check does
not execute NPU arithmetic or establish VM inference.


## Named MainRegisterMap component layout

The formatter at `0x6ca01a0` identifies its object as `MainRegisterMap`
using the string at `0x15ab9eb`. Its named field calls establish the
following component offsets independently of the lowering function's
aggregate copies:

| Field | Offset | Field-pointer instruction |
| --- | --- | --- |
| fetch_unit | 0x000 | 0x6ca01e4 |
| data_path_route_main_context | 0x080 | 0x6ca01ea |
| data_path_route_channel_config | 0x084 | 0x6ca020d |
| dot_product_engine | 0x088 | 0x6ca0296 |
| transpose_engine | 0x0f8 | 0x6ca027c |
| commit_unit | 0x100 | 0x6ca0339 |
| vector_route_unit | 0x160 | 0x6ca0371 |
| vector_reduce_unit | 0x1c8 | 0x6ca04b8 |
| vector_arithmetic_unit | 0x230 | 0x6ca0bfc |

The arithmetic pointer agrees with the copy into aggregate offset `0x230`
and its subsequent raw SFR byte-slice consumer. The route and reduce
components preceding it are distinct from the arithmetic block; similarly
named defaults or fields must not be moved between those components.
Some formatter branches print a disabled label instead of a component;
the table uses the branches passing pointers into the actual object.

The fetch field's Debug vtable method relocation at `0x71e50d8` resolves
to `0x6ca4790`; the commit field's at `0x71e5138` resolves to `0x6c9ff00`;
the vector-route field's at `0x71e5158` resolves to `0x6ca4170`.
The fetch formatter constructs direct field pointers at offsets 0x08,
0x10, 0x18, 0x1c, 0x20, 0x30, 0x50, 0x54, 0x56, 0x58, 0x59, 0x5a,
0x5b, 0x5c and 0x5e. Its named scalar field calls identify `base` at 0x18,
`size` at 0x1c, `flit_count` at 0x50 and `words_per_packet` at 0x54.
The commit formatter identifies `base` at 0x08, `in_size` at 0x0c and
`size` at 0x0d, with further field pointers at 0x10 and 0x20.
These names locate the input/output configuration boundary; they do not
establish whether addresses count bytes, SRAM words or another unit.

`inspect-rngd-main-register-map.py` verifies the driver hash, exact name
strings, field-pointer instruction bytes and three formatter relocations.
Its result is recorded in `tests/reference/rngd-main-register-map.json`.
The script is static and invokes neither a compiler nor vendor code.
Array formatting has conditional temporary representations, so a linear
scan of its calls must not treat every temporary pointer as an object
field. The inspector checks the original prologue pointers instead.
Complete field-value encodings and a runnable SFR image remain unfinished.


### Scalar widths in fetch and commit components

The fetch and commit formatters pass the scalar field pointers through
three shared Debug vtables. Each method dereferences the field-reference
wrapper and dispatches to a dynamically linked Rust numeric formatter.
These are `R_X86_64_GLOB_DAT` relocations (type 6), so interpreting them
as relative relocation addends would lose the type evidence.

| Debug vtable | Wrapper | Decimal Display slot | Demangled scalar type |
| --- | --- | --- | --- |
| 0x71e5020 | 0x6c82a50 | 0x72461c0 | u16 |
| 0x71e5040 | 0x6c829f0 | 0x7245fc0 | u32 |
| 0x71e5060 | 0x6c82960 | 0x7245850 | u8 |

The default-format tail branches are at `0x6c82a64`, `0x6c82a04` and
`0x6c82974`. Their RIP-relative jumps resolve to the slots above.
The linked dynamic symbol names demangle with `c++filt -s rust` to
`<u16 as core::fmt::Display>::fmt`, `<u32 as core::fmt::Display>::fmt`
and `<u8 as core::fmt::Display>::fmt` (with the pinned crate disambiguator).
The inspector checks the exact mangled names, relocation types, wrapper
bytes and jump displacements, and records them in its JSON result.

Combining these types with the named field-pointer calls establishes:

| Component | Field | Relative offset | Scalar width |
| --- | --- | --- | --- |
| fetch | base | 0x18 | u32 |
| fetch | size | 0x1c | u8 |
| fetch | flit_count | 0x50 | u32 |
| fetch | words_per_packet | 0x54 | u16 |
| fetch | zero_point_fetch_limit | 0x56 | u16 |
| fetch | outer_size_log | 0x59 | u8 |
| fetch | outer_dim0_size_log | 0x5a | u8 |
| fetch | outer_dim1_size_log | 0x5b | u8 |
| fetch | outer_dim0_chunk_size | 0x5c | u16 |
| fetch | outer_dim1_chunk_size | 0x5e | u16 |
| commit | type_conversion | 0x00 | u16 |
| commit | base | 0x08 | u32 |
| commit | in_size | 0x0c | u8 |
| commit | size | 0x0d | u8 |

These are storage widths, not validated hardware value ranges. In
particular, a u32 base does not establish byte addressing, and u8 size
fields do not establish linear versus logarithmic size encoding. The
address and size conversion paths must supply that remaining evidence.
