# RNGD Probe Batch Evidence Status

## Acceptance interpretation

The `true` fields below are the historical coverage assembler's verdicts on
its own fixture schema. They are not proof that every RNGD opcode or every
operand mode executes with the claimed effect on silicon. The independent
seven-bit opcode inventory in [ISA_128_CALLS.md](ISA_128_CALLS.md) records
retirement under the archived schedules for 23 values and pending or failed
completion for the other 105; the underlying raw sweep trace is absent. The
strict per-opcode data-effect gate is **0/128**. The public-source audit in
[REVERSE_ENGINEERING.md](../../../REVERSE_ENGINEERING.md) separates the
128-value TUC field from the ARM64, VE/SFR, DMA and PCI command spaces. The
current whole-model, all-opcode, all-device-feature VM acceptance result is
**0%**. The current auxiliary Linux KVM suite at
[`rngd-linux-vm.json`](../../../tests/reference/rngd-linux-vm.json) passed:
91 harness rows, 89 executed, 2 feature-gated skips, 1,529 cases passed and
zero failed in 42.316 guest seconds. Its
[`VM console`](../../../tests/reference/rngd-linux-vm-console.log) and JSON
have SHA-256 values
`13b05b79a3f0aeb5d0cbfb76218034086f02b73c5838ab928ca84e5b2d8439e1`
and `c2e92be5dfa4453366600340fa7e57542dc0b3131baa4df2751569513257b558`
respectively. The suite validates encoder, bounded ARM64 model and host API
tests in a Linux VM with a virtual device model. Physical RNGD VFIO Linux VM
evidence covers the byte-exact BF16 and GPT-OSS checkpoint
tiles recorded in [BF16_VM_CONTRACTION.md](BF16_VM_CONTRACTION.md).
Historical flags and the batch-specific QEMU gate in sections 1–20 retain
their original snapshot meaning so the earlier assembler can be audited
without treating its `complete` label as the final acceptance result.
The current strict [coverage assembly](../../../tests/reference/rngd-hardware-coverage-2026-09-24.json)
accepts the fresh VM evidence and scores 14 of 105 requirement fields and
zero of 15 complete hardware requirements. Its SHA-256 is
`fd69cce025ef49770e91f6c1bcb68c9ad6eb80825faeaa9fe202b6961ef84c7d`.
The missing witnessed raw runs and whole-task effects keep the final verdict
at 0%.
The independent [evidence integrity report](../../../tests/reference/rngd-evidence-integrity-2026-09-24.json)
has SHA-256
`4113af33b9b1c646acfa580ef4535d28f3fa4871380a6d1ad9eefd2115e39ed2`.
It independently counted the 1,529 KVM cases and the own-driver 11/11
transcript. Twelve of fourteen archived hardware run SHA-256 pins match;
`architectures.jsonl` differs from its pin and `indirect-dma.jsonl` is absent.
The direct 7,810-record guest serial proves the 32-byte output, while its
command-to-guest binding and host restoration have separate provenance and
remain unverified by that file alone.
The fail-closed [local acceptance preflight](../../../tests/reference/rngd-acceptance-preflight-2026-09-24.json)
has SHA-256
`72c5e42a6dfb0c61cae0b6a045f330c74edaa46050c8dc5c5ae2c679836ec5f1`.
It reports 0 of 4 complete gates and is a diagnostic over pinned files;
the full VM acceptance runner remains the decisive test.

## Final acceptance matrix (2026-09-24)

The final percentage measures one complete run of every required model,
hardware function, opcode effect and matched performance test through
`wasm-direct run` or `wasm-direct gateway` in a Linux VM. It is **0%** until
that run passes as a whole. The rows below distinguish measured work from
the additional proof each requirement needs.

| Requirement | Current measured result | Proof required for final acceptance |
| --- | --- | --- |
| T01: all 128 TUC opcodes | 128 callable encodings and four archived stimuli per value; 23 values retired under those stimuli | Fresh VM raw trace and complete legal operands, side effects, errors and ordering for every valid value |
| T02: indirect DMA | Address-entry encoder and bounded fixtures | Both list and address modes, both directions, guards and fault outcomes on hardware |
| T03: PCI, ring, DMA, recovery | Direct VFIO `wasm-direct run` retired BF16 checkpoint tile; host driver restored after every measured VM | Every BAR, SG/P2P path, IRQ, timeout, cancellation and reset ownership transition |
| T04–T05: register files and fetch | BF16 packed TRF and direct fetch used by the physical tile | Complete TRF/VRF, conversion, table and padding mode space |
| T06–T09: contraction, accumulation, vector and nonlinear | Physical BF16 8×16 result matched 32 expected bytes; bounded model fixtures passed in KVM | FP8/INT8/INT4, arbitrary shapes and hardware special-value results |
| T10–T12: sparse, training and FFT | Encoder/model fixtures ran in the 1,529-case KVM suite | Full hardware results across required shapes, gradients and FFT sizes |
| T13: multi-PE and multi-card | Four physical cards served official GPT-OSS-120B in Linux VM | Polytime multi-card execution and P2P/completion results |
| T14: full models | Official GPT-OSS-120B produced HTTP 200; Polytime compiled marker ran one checkpoint tile | Polytime full GPT-OSS-120B and every September Ollama catalog model through VM gateway |
| T15: published performance | Official four-card VM answered 20/20 repeated cURL requests; token-ID strict TPOT remained unscored | Same-condition Polytime gateway cURL loop and published two-card performance reproduction |
| T16: semantic ledger | Strict coverage assembly scored 14/105 fields and 0/15 complete requirements | Complete independently witnessed receipts for every field |
| T17: firmware lifecycle | VFIO one-PE tile, own-driver one-PE tile, own-driver four-card VM bind/SMI, and vendor source-grounded four-card PE deinitialization/recovery completed | All PE ownership, scheduler, timeout and reset transitions |
| T18: VM integration | Auxiliary Linux KVM suite passed 1,529/1,529 cases across 89 executed harnesses | One physical-NPU VM final run containing all preceding functions and models |
| T19: independent lowering | `marker::<Accelerator, arch::Npu, _>` preserved in PolyASM; latest 7,810 machine record produced exact checkpoint tile | General sound target placement and full decoder generation in gateway Work lane |
| T20: architecture extension | `src/arch/furiosa/rngd` and extensible NPU crate exist at version 0.1.0 | Maintain the documented architecture boundary while adding full RNGD coverage; other NPU/TPU families remain planned |
| HTTP guest and own kernel driver | Guest exports POST route; own-driver one-card VM passed 11/11 commands including SMI, DMA, firmware ioctl, 38,000,000 µW hwmon and an exact 32-byte GPT-OSS tile through `wasm-direct run`; four-card VM bound all cards and the installed `furiosa-smi info` showed four rows | NPU-backed full HTTP tokens and own-driver execution of the entire official model |

The HTTP artifact's Work lifecycle reaches the current gateway's Polytime
lane, while the direct NPU machine runner accepts a non-Work image. The
current CLI returns `unexpected argument '--machine'` for
`wasm-direct gateway --machine rngd`; the [guest integration contract](../../../../../examples/ai-inference/gpt-oss-120b/INTEGRATION.md)
records the exact source path and command. A request reaching `engine::infer`
receives `CheckpointAbsent` until a full checkpoint binder is installed.

The 7,810-record [direct VFIO VM serial log](../../../tests/reference/physical-vm/marker-record7810-2026-09-24.log)
has SHA-256
`79cc655ccc76335ca315187ff0864ea36ba0cedf43eb16fb5a0cd1b300c2d691`
and ends with `MARKER_DIRECT_VM_PASS` and exit 0. The
[own-driver VM transcript](../../../tests/reference/physical-vm/custom-driver-marker-record7810-2026-09-24.log)
has SHA-256
`6c07a4b32fbe6a796b7f2e0f37239111d79c87a083849385f8ea7e8a2519b98f`;
it records 11 guest command exits at 0, `CUSTOM_DRIVER_MARKER_EXACT=1`,
balanced admin queues, zero hardware error and `HOST_DRIVER_RESTORED`.
The direct VFIO serial file records guest execution; the host restoration
was checked separately after that VM.
The own-driver four-card SMI gate ran in a 16 GiB Linux VFIO VM. Its guest
log at `/mnt/build/polytime-npu-work/driver-agent-4card-driver-admin-gate-guest.log`
has SHA-256
`705431f0af79c7ca7a1b0eaafe27c222018a8df7fc6e381532a7dd4e1213d142`;
it records `CUSTOM_DRIVER_FOUR_CARDS_BOUND`, four `furiosa-smi info` rows,
`OFFICIAL_VM_DRIVER_READY` and a normal powerdown. The wrapper log at
`/mnt/build/polytime-npu-work/driver-agent-4card-driver-admin-gate.log`
has SHA-256
`af74672f3253bb01635219212a960578c3a86b675d27b5657b3f067f4f9ce6d8`
and records all four host-driver restorations. The full-model serving gate
remains separate.
The final own-driver auxiliary local suite after the DMAR and PE-mask changes
passed 133/133 checks, including 23/23 node checks. Its log at
`/mnt/build/polytime-npu-work/driver-agent-full-local-final-tests.log`
has SHA-256
`530f6dc07f7cee6bd49544603439c0a28fce961dd5d8c0d1a0c42bae24965434`.
The combined kernel module build log has SHA-256
`99a903c55bec0b4df3334ef38f8d5d98fbd99d7bfe00947a8db921559ba30649`.
These checks validate local ABI logic and buildability; the four-card VM
remains the hardware acceptance witness.
The first 104 GiB own-driver four-card serving VM reached the official
GPT-OSS-120B `furiosa-llm==2026.3.0` FXB loader and its TP32 mesh across
32 PEs. Engine initialization returned `Npu npu0pe0-3: EINVAL` before HTTP
readiness. The guest log at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-guest.log`
has SHA-256
`50343f2c757791a359966fd68f9f50ef126d10c4bd4f4db25c8dac2a1b56603f`;
the wrapper log at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve.log`
has SHA-256
`cd3e0092fe2646f6f16d2757fa3f3aabfd5a8933e26512da917fce73862024fe`
and records all four host-driver restorations. This is a failed full-model
receipt. The subsequent syscall trace identified the first rejection as
`NPU_DMAR_SET_GROUP` with a 200-byte SDK request: the initial node handler
accepted only the eight-byte fixed header. The corrected handler accepted
that request and established peer groups on all four cards. Its diagnostic
guest log at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-diagnostic-guest.log`
has SHA-256
`ef8d356d7167c4c9e57b3e0c09a9fd72e0393d3ce5256fe79279c5eee0f9fa6a`;
the trace manifest has SHA-256
`510db85311e3560c7241f5b54860ec0ef4900e2343323aa4647b9700ce39a280`.

The next 104 GiB VM applied that DMAR size correction and reached the first
successful group on every card. The official SDK then called
`NPU_DMAR_SET_GROUP` again for an existing mapping, and the driver returned
`EBUSY` at its PE quiescence check. The guest log at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-200-guest.log`
has SHA-256
`04e627f2e6f628f7f35b0a9b14c0f4ba73a02c672cbfb9eb102e9274732657f5`;
the preserved syscall trace manifest at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-200-trace/SHA256SUMS`
has SHA-256
`010bcbfd4d7e8e592f1e5c1b554b86cf273dba625ccefa8a5fd182715b7ee953`.
The official kernel driver reuses the existing mapping for that call. The
own-driver exact-match reuse path now returns the established BAR4 address
and size before the PE quiescence check; its compiled module has SHA-256
`b5425fe8b0b811be660f94552437af14d3bf3dbe411692915638cfa8fb913d34`.
The resulting four-card VM passed the repeated DMAR request on all cards.
It then returned `EBUSY` on management ioctl `N/3` for PE4–7 ATU placement:
the own driver required all PEs to be closed while PE0–3 were already open.
Its guest log at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-reuse-guest.log`
has SHA-256
`7694b75563c215766d89109b76903ccb42df6be27d3192c7e64a08f99cfcedd9`;
the syscall trace manifest at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-dmar-reuse-trace/SHA256SUMS`
has SHA-256
`2182d1604df901e0ae2b52b9b72f3baaa7546b262f916b05640042e30528bc00`.
All four host bindings were restored. The PE-mask-specific ATU gate now
matches the vendor command's selected-PE semantics; the compiled module has
SHA-256
`3154fc7d06212efe22c03c38485c3cbc1f0cac1ec32d619f15f9314918bb5405`.
The next four-card VM determines its full-model result.
That VM passed first and repeated DMAR group setup, ATU setup for both
disjoint PE groups, all `pe0-3` and `pe4-7` opens, GET_CAPS, eight PE
96-byte shared mappings and eight `io_uring` setups/entries. The official
engine then exited while loading
`edfs/first_tokenwise_tw4.edf`, before HTTP readiness. The guest log at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-atu-mask-guest.log`
has SHA-256
`01c91c2bc6ff8ad994d4c26e1047b5b41d1e51946b7f320fb37835d6c5335f1b`;
the syscall trace manifest at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-atu-mask-trace/SHA256SUMS`
has SHA-256
`36d35b322f41f23424af355989ba2c23a1d90c3d40b03c08adad31096924db96`.
All four host bindings were restored. PE IPC completion and EDF DMA
effects are the next diagnostic boundary.
The fifth 104 GiB VM instrumented that boundary. All eight PE groups
submitted their first 222-byte `io_uring` IPC request and received a
32-byte CQ response with first word zero. The native engine advanced to
the DP group, then exited while loading
`edfs/last_tokenwise_moe_with_lm_head_tw4.edf`, before HTTP readiness.
The guest log at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-ipc-diagnostic-guest.log`
has SHA-256
`6391eda7434f6e22d8985856926568be702dfa28604a880cdccf0d35c2ba1244`;
the syscall trace manifest at
`/mnt/build/polytime-npu-work/driver-agent-4card-stable-serve-ipc-diagnostic-trace/SHA256SUMS`
has SHA-256
`544de604dcae0fd97a06b68f20448f4f8786bb2bdf46bc5f320a547c7c33c241`.
All four host bindings were restored. The observed first IPC responses
validate submission/completion for that request; the complete EDF load and
token generation remain open hardware results.

The sixth 104 GiB own-driver VM recorded the complete first PE IPC reply:
`[0, chip-specific word, 0x4c45485f54524550, 0x5f5f5f5f5f5f4f4c]`
(`PERT_HELLO______` in little-endian bytes). It recorded no PE opcode
`0x80` PDMA request before the official loader exited at
`edfs/mid_tokenwise_moe_tw4.edf`. Its guest log SHA-256 is
`037ed3ee53a99a70c8155eb0e9bc7f3c9aa3f9ac58fdc953310434415ffa6ddf`;
the syscall trace manifest SHA-256 is
`699df11179cc277056965979482e93d508911af2de6996cbfac7809daa40230d`.
Module SHA-256 was
`4fd8324cf358a4d8685fb520983be9a9935ce0a5b17896a10cccb78dd34a43b1`.
The wrapper restored all four host bindings. The differing EDF name in the
fifth and sixth parallel loader runs does not establish which earlier EDFs
completed.

The independent module then gained local PDMA channel `io_uring` scatter
read/write and local HBM copy plus remote channel scatter copy. The installed
2026.3.1 vendor source declares local opcodes 0–4 in `npu_pdma_uapi.h:83-87`
and local command dispatch at `npu_pdma_uring_cmd.c:629-679`. The current
module implements 0–2 and remote opcode 0; DMA-BUF local opcodes 3–4 remain
an explicit `EOPNOTSUPP` gate. This is a source and local-build contract
until the seventh VM result is recorded. Module SHA-256 is
`2b6b16ceafef49e1d722cd140c6520056224907df1fffe4a9f14cd2e3769d249`;
its 133/133 local tests have log SHA-256
`8dfaf25d5a9b6e6991e78e003c29f197938df20def1cd1cb74a03cba76f7d33c`.

The official-driver four-card comparator before FLR failed at the signed
bootloader `NPU_PDMA_COPY_PE_FW` stage on all four cards, before EDF. Its
guest log SHA-256 is
`0311dc59ae772ab84a1b7b0ccd807867f1519e02e4c74a71a94a4d8124555d8a`.
Each card's singleton IOMMU group and `reset_method=flr bus` were checked;
the four-card sequential FLR transcript SHA-256 is
`e521c623795ff410be414171336868cca4f307f6ce417fcdbbe4b42d55485d86`.
This scoped reset restored official-driver bind and `furiosa-smi info` four
rows; an earlier e4-only FLR had failed to clear a different firmware state.
After FLR, the official 2026.3.0 TP32 FXB VM loaded 60.8 GiB of parameters,
claimed 32 PEs and reached Uvicorn HTTP readiness. A guest BPFtrace capture
attached ten vendor probes and observed at least the first 32 local PDMA
`io_uring` commands as opcode 1 scatter writes. The guest and BPFtrace logs
have SHA-256 values
`487632f3d352822e22f32b012f5657d0f0f12746d8d95a468604ff50c373cc7f`
and `abe32810987fb612080f953912530e820e46d6575c03635b0f8cedffb38c5ae2`.
The first HTTP POST returned status 200 in 0.779267 s but its 427-byte SSE
held `choices=[]` and zero tokens; npu1 PDMA channel 4 then returned EIO and
the official scheduler terminated. The cURL receipt SHA-256 is
`8a86f599bc7a36460802be6e84caa0935f50ea7ef229c4d7946a4ef76493c4e8`
and the response SHA-256 is
`8bbf6a45b834a34bf7fb576d7f6c09c9b9a3fea69f99489e723234d6d4da2d01`.
The wrapper restored all four host `furiosa_rngd` bindings. HTTP readiness
and vendor opcode-1 use passed; a generated model answer in this comparator
run did not pass.

The seventh own-driver four-card VM used the source snapshot with module
SHA-256 `2b6b16ceafef49e1d722cd140c6520056224907df1fffe4a9f14cd2e3769d249`.
Its first 64 logged local opcode-1 transfers completed across channels 0–3
of all four cards, then the card-wide two-second bridge admission returned
about 390 `EBUSY` results before HTTP readiness. A read-only BAR0 snapshot
showed START=0 on all 32 PLDA channels and STATUS=1 on 31. The remaining
npu1/ch4 STATUS=`0x40` is vendor `stop_by_usr`, a STOP trace rather than a
hardware fault. The guest log SHA-256 is
`0fa479893d837f814ab4af6f3b0bb4971bf8e1623cf8f72e678802f16a465a5a`;
trace manifest SHA-256 is
`5607fb29ad117d163af413b4c035eb1c38dae82f8508f7dd02f24bd07836de6d`.
The wrapper restored all four host drivers.

The eighth own-driver module uses a separate lease per physical PLDA channel,
tracks active transfers through PCI removal and quiesces ambiguous DMA START
failures before releasing coherent allocations. It also implements vendor
local channel `read_iter`, `write_iter` and `llseek`. Module SHA-256 is
`fe60750d52f78c73a5c646874ac11ca085c8162d881de9e90238f2886b852a08`,
initramfs SHA-256 is
`2d6f02bf03bf896875f33cedbf69ffa0feb6284a6e8ebe7678fd6b1d466069c3`,
and 133/133 local checks passed. Its four-card VM bound all devices,
populated four installed `furiosa-smi info` rows, and completed the first
64 logged local opcode-1 transfers across channels 0–3 of all four cards.
The print cap then limited DMA success visibility. The trace contained
91 files and no traced `EBUSY`, `EIO` or `EINVAL`. A later successful
`mmap` at guest local time 20:58:59 in `custom-serve.trace.360` shows that
the loader continued after the first-64 serial print cap. At 11:59:53 and
12:00:18 UTC, host QEMU logical read counters were 44,739,500,842 and
44,788,104,948 bytes: 48,604,106 bytes over 25 seconds (1.94 MB/s).
This host file-read metric does not measure PLDA throughput or remaining
model bytes. The guest was stopped under the bounded VM wrapper before
EDF/HTTP readiness; `HTTP_POST_OK` count is zero and model answer count is
zero. Guest log SHA-256 is
`3bd891f2c5e5d18cbbd735a3c585da9bd6bc74d776ef5bbb16feb8804518a89d`;
trace manifest SHA-256 is
`75c2b4bccb562c14b759c7d6d5f738a085432a12a114caa7bc93cae966894c8f`.
All four host functions returned to `furiosa_rngd` with null overrides,
QEMU absent and four populated official SMI rows. The first-block model
loading throughput and phase remain unmeasured; aggregate PDMA counters
and a source-aligned scatter/gather comparison are the next driver gate.

The 10:58 UTC final local preflight originally had SHA-256
`b3221f6cdfb891bfa6c2f0b0f28becc6f46e43fd60f6eabb4d8392b44b151cf6`.
It scores 0 of 4 required complete gates and final acceptance 0%. Its
read-only result is a diagnostic; the full physical-NPU final test retains
the same all-requirements contract.

The 11:13 UTC model-readiness correction separates classification names and
the direct host-side decoder from PolyASM VM whole-model execution. The
[model coverage](../../../tests/reference/rngd-model-coverage.json) SHA-256 is
`d85bcad52cf974bf115fbac2ff95050bd2871fc49ab3e8f7ab105467956c3942`:
240 names classified, 0 verified PolyASM decoders, 240 awaiting. Four model coverage
tests pass. The updated
[local preflight](../../../tests/reference/rngd-final-preflight-2026-09-24.json)
SHA-256 is
`88456c3250e553f464884c35313f733fefd419bb773ba7f8f74e931b2fadfd8f`;
it retains 0/4 complete gates and 0% final acceptance. A forged
`native_decoder_ready` row fails against the Rust architecture and per-model
PolyASM execution registries.

The 11:26 UTC [strict hardware coverage](../../../tests/reference/rngd-hardware-coverage-2026-09-24.json)
SHA-256 is
`fd69cce025ef49770e91f6c1bcb68c9ad6eb80825faeaa9fe202b6961ef84c7d`.
The 128 opcode effects and 240 PolyASM model rows are checked against their
underlying entries and implementation registries. T1 and T14 are false;
14/105 individual fields and 0/15 complete hardware requirements are verified.

The [model cache capacity measurement](../../../tests/reference/rngd-model-cache-capacity-2026-09-24.json)
has SHA-256
`a773ad439803f669dcb0e5c9b6d47bbe33fffa483417162a53c52321b132eeed`.
The 220 available Ollama registry manifests name 599 unique blobs totalling
4,739,993,383,690 bytes; `/mnt/build/models` had 1,923,422,646,272 free
bytes when measured. The 20 absent latest-tag manifests and separate BF16
checkpoint weights sit outside this lower bound. A single simultaneous preload needs
at least 2,816,570,737,418 additional bytes at this mount. The cached official
GPT-OSS and Qwen checkpoints remain available for the next full-model VM runs.

**목차**

- [1. Scope](#section-1)
- [2. Method](#section-2)
- [3. Verifier verdicts](#section-3)
- [4. The shared QEMU gate](#section-4)
- [5. All TUC instructions and operand semantics](#section-5)
- [6. DMA including indirect source and destination](#section-6)
- [7. PCI and MMIO transport](#section-7)
- [8. TRF and VRF modes](#section-8)
- [9. All fetch conversions and table lookup](#section-9)
- [10. BF16, FP8, INT8 and INT4 contraction](#section-10)
- [11. Temporal and spatial accumulators](#section-11)
- [12. Vector arithmetic, predicates and indexers](#section-12)
- [13. All nonlinear modes and special values](#section-13)
- [14. Sparse hardware addressing](#section-14)
- [15. Training gradients and updates](#section-15)
- [16. FFT](#section-16)
- [17. Multi-PE and multi-card execution](#section-17)
- [18. Full model architectures and checkpoint encodings](#section-18)
- [19. Matched published-model performance](#section-19)
- [20. Command index](#section-20)

<a id="section-1"></a>

## 1. Scope

One hardware probe batch wrote thirteen JSON lines files into
`/mnt/build/polytime-npu-work/runs/`. Each file has one verifier in
`hack/polytime/furiosa-npu/` that reads the lines, holds them to the model the
probe computed beside each case, and writes one evidence document.
`hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py` reads those
evidence documents and derives fifteen requirement rows with seven acceptance
fields each.

This specification states, for every one of the fifteen rows, the run file the
batch produced for it, the verdict its verifier answered, the acceptance fields
that batch turns true, and for every field that stays false the exact clause of
the assembler condition that blocks it.

Ten verifiers accepted their run and wrote evidence. Three refused and wrote
nothing. The batch turns 64 of the 105 acceptance fields true and completes
2 of the 15 rows.

All run paths are relative to `/mnt/build/polytime-npu-work/runs/`.
All producer paths are relative to `hack/polytime/furiosa-npu/`.
All evidence paths are relative to `contrib/polytime-machine-npu/tests/reference/`.
All implementation paths are relative to `contrib/polytime-machine-npu/`.

<a id="section-2"></a>

## 2. Method

Each verifier ran over its own run file with `--output` pointed at
`/mnt/build/polytime-npu-work/runs/<name>-evidence.json`, so the batch's live
reference directory stayed untouched.

The assembler then ran twice over two staged copies of the reference directory:

| Staging tree | Contents |
| --- | --- |
| `assemble/baseline` | The reference directory with all thirteen probe-batch evidence names removed. |
| `assemble/overlay` | The same tree with the ten evidence documents this batch produced installed under their reference names. |

A field this batch turns is a field that answers `false` in the baseline tree
and `true` in the overlay tree. The baseline turns 14 fields; the overlay turns
64. A third run of the assembler over the live reference directory answers the
same 64 fields, field for field, so the evidence this batch produced reproduces
the state the directory already carries.

The three names whose verifier refused carry a placeholder document in the live
reference directory that holds a `false` verification flag and an empty `cases`
array. A placeholder of that shape and an absent file answer the same seven
`false` fields, because every clause of every field reads a case property or a
verification flag.

<a id="section-3"></a>

## 3. Verifier verdicts

| Run file | Lines | Verifier | Exit | Verdict |
| --- | --- | --- | --- | --- |
| `pcie-transport.jsonl` | 2910 | `verify-rngd-pcie-transport.py` | 0 | `{"cases": 2910, "faults": 0}` |
| `register-file.jsonl` | 582 | `verify-rngd-register-file.py` | 0 | `{"cases": 582, "enumerated_modes": 582, "verified": true}` |
| `fetch-modes.jsonl` | 184 | `verify-rngd-fetch-modes.py` | 1 | `{"cases": 184, "verified": false, "missed": [16 names]}` |
| `contraction.jsonl` | 1568 | `verify-rngd-contraction.py` | 1 | `ValueError: feed-data-type-0-matched misses its model` |
| `accumulators.jsonl` | 863 | `verify-rngd-accumulators.py` | 0 | `{"cases": 863, "accumulators_verified": true}` |
| `vector-units.jsonl` | 6125 | `verify-rngd-vector-units.py` | 1 | `ValueError: 512 cases miss their model, first: rhs_or_rf/1/0/0` |
| `nonlinear.jsonl` | 296 | `verify-rngd-nonlinear.py` | 0 | `{"cases": 295, "nonlinear_verified": true}` |
| `sparse.jsonl` | 115 | `verify-rngd-sparse.py` | 0 | `{"cases": 115, "sparse_verified": true}` |
| `training.jsonl` | 49 | `verify-rngd-training.py` | 0 | `{"cases": 49, "training_verified": true}` |
| `fft.jsonl` | 68 | `verify-rngd-fft.py` | 0 | `{"cases": 68, "modes": 68}` |
| `multi-pe.jsonl` | 5071 | `verify-rngd-multi-pe.py` | 1 | `{"cases": 5070, "misses": 65, "recomputation_failures": 0, "multi_pe_verified": false}` |
| `architectures.jsonl` | 34 | `verify-rngd-architectures.py` | 1 | `ValueError: model.rs declares other axes` |
| `performance.jsonl` | 60 | `verify-rngd-performance.py` | 0 | `{"cases": 60, "unreached": 0}` |

Three verifiers raise before writing, so `rngd-contraction.json`,
`rngd-vector-units.json` and `rngd-architectures.json` carry nothing from this
batch. Two verifiers write their document and then exit 1, so
`rngd-fetch-modes.json` and `rngd-multi-pe.json` carry a complete case list
beside a `false` verification flag.

<a id="section-4"></a>

## 4. The shared QEMU gate in the archived batch

Thirteen of the fifteen rows read `vm_verified` through `vm_suite_verified`,
which holds four clauses over `rngd-linux-vm.json`: the file exists, `passed`
is `true`, `numerical_tasks_passed` is `true`, and the suite list names the
crate integration test the row owns. The following table describes the
archived probe batch's QEMU snapshot; the current file and result are stated
at the top of this document.

| Clause | Value in the archived batch |
| --- | --- |
| File present | Yes |
| `numerical_tasks_passed` | `true` |
| Suite names the row's test | Yes, for all thirteen tests |
| Crate carries `tests/<name>.rs` | Yes, for all thirteen tests |
| `passed` | `false` |

`passed` read `false` in that snapshot because the run recorded `failed_cases: 2` over 89
executed harnesses and 879 passing cases, with
`sources_without_a_passing_harness: ["model_coverage", "virt_pci"]`.

This gate is the single blocking condition for `vm_verified` on rows 3 through
15. This probe batch carries no QEMU run and turns none of those thirteen
fields. Every row section below names this gate as its `vm_verified` condition
and does not restate the numbers.

<a id="section-5"></a>

## 5. All TUC instructions and operand semantics

**Run file**: none. This row reads `rngd-opcode-universe.json`,
`rngd-instruction-semantics.json`, `rngd-packed-fields.json` and
`rngd-instruction-set.json`, and the probe batch produced none of them.

**Verifier verdict**: not applicable.

**Fields turned by this batch**: none.

**Field state**: all seven fields answer `true` from evidence pinned before
this batch. The row is complete.

<a id="section-6"></a>

## 6. DMA including indirect source and destination

**Run file**: none. This row reads `rngd-indirect-dma.json`,
`rngd-runtime-analysis.json` and `rngd-control-source.json`.

**Verifier verdict**: not applicable.

**Fields turned by this batch**: none.

**Field state**: all seven fields answer `true` from
`rngd-indirect-dma.json`, which carries `address_entry_verified: true`, and
from `tests/indirect_dma.rs`. The row is complete.

<a id="section-7"></a>

## 7. PCI and MMIO transport

**Run file**: `pcie-transport.jsonl`, 2910 lines,
sha256 `98e29509b4297e69e391f5d0686dab647d5a9c1589c97604004b055ed27b1e81`.

**Verifier verdict**: `verify-rngd-pcie-transport.py` exit 0,
`{"cases": 2910, "faults": 0}`. The evidence carries
`pcie_transport_verified: true`, `case_total: 2910` and its run digest.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/pcie.rs` and `src/arch/furiosa/rngd/pcie_mapping.rs`, both files the crate carries, and `rngd-current-build.json` carries `exit_code: 0`. |
| `calling_convention` | true | `record_contract` and `model_contract` carry text, `rngd-control-source.json` carries a named PLDA address map and named bitfield views, every `_t` aggregate the model contract quotes appears in that inventory, and every case carries `encoded == model`. |
| `usage` | true | The driver example exists, the group tally equals the declared `groups`, the case count equals `case_total`, and the run digest is pinned. |
| `expected_results` | true | Every case carries `matches_model: true`, `observed == model` and `transported: true`, and `faults` is empty. |
| `examples` | true | The enumeration holds, every case encodes to its model, and every case carries a name. |
| `native_verified` | true | `pcie_transport_verified: true`, no faults, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4: `rngd-linux-vm.json` carries `passed: false`. |

<a id="section-8"></a>

## 8. TRF and VRF modes

**Run file**: `register-file.jsonl`, 582 lines,
sha256 `c004cfdbacdbae6977a9ffdfd3b5c7108984d5bc17cf7cb007f8e51f26d21e46`.

**Verifier verdict**: `verify-rngd-register-file.py` exit 0,
`{"cases": 582, "enumerated_modes": 582, "verified": true}`. The evidence
carries `register_file_verified: true`.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/register_file.rs` and `src/arch/furiosa/rngd/operand.rs`. |
| `calling_convention` | true | `mode_contract` carries text, the named task builder is a function the crate defines, every case carries `command_word == model_command_word` and `operands == model_operands`, and `rngd-packed-fields.json` and `rngd-lowering-contracts.json` carry their layouts and functions. |
| `usage` | true | The driver example exists, the case count equals `enumerated_modes`, and the case names reach both the `trf` and the `vrf` unit. |
| `expected_results` | true | Every case carries `matches_model: true`, `observed_words == encoded_words` and `observed_opcode == opcode`, and `misses` is empty. |
| `examples` | true | The enumeration holds, both files are reached, and every case carries encoded words. |
| `native_verified` | true | `register_file_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-9"></a>

## 9. All fetch conversions and table lookup

**Run file**: `fetch-modes.jsonl`, 184 lines,
sha256 `90b6f064f628fb9f7c7a7708354771ad24319a69d55214b553fecaab8e027337`.
Groups: 16 conversion, 13 fetch-mode, 64 lookup-geometry, 91 table-lookup.

**Verifier verdict**: `verify-rngd-fetch-modes.py` exit 1. Every structural
requirement holds, so the verifier writes its evidence and then refuses on the
case list:

```
{"cases": 184, "verified": false, "missed": ["conversion-code-01",
 "conversion-code-03", "conversion-code-11", "conversion-code-12",
 "conversion-code-13", "conversion-code-14", "mode-zero-points-0-tail-false",
 "mode-zero-points-0-tail-true", "mode-zero-points-1-tail-false",
 "mode-zero-points-1-tail-true", "mode-zero-points-2-tail-false",
 "mode-zero-points-2-tail-true", "mode-zero-points-3-tail-false",
 "mode-zero-points-3-tail-true", "mode-zero-point-bytes-0x00",
 "mode-zero-point-bytes-0xff"]}
```

**The property that fails**: all 16 missed cases carry
`error: "RNGD task launch failed"` and no observed window, so
`matches_model` stays `false`. They fall into two sets:

- Six of the sixteen conversion codes: 1 `Int4ToInt5`, 3 `Int8ToInt9`,
  11 `Int4ToInt9`, 12 `Int16ToInt9`, 13 `Float8e4m3ToBfloat16` and
  14 `Float8e5m2ToBfloat16`. These are exactly the codes whose widened target
  is `int5`, `int9` or `bfloat16`. The seven codes that widen to `int32` or
  `float32` (2, 4, 5, 6, 7, 8 and 9), code 10 `Float32ToBfloat16` and code 0
  `None` all match. Code 15 matches because its model is the rejection it
  received.
- Ten of the thirteen fetch-mode cases, which is every case with
  `mode_code: 3` (`TensorLoopWithZeropoints`): the eight
  `num_zero_points` by `zero_point_tail_mode` settings, and the two
  zero-point byte edges `[0, 0]` and `[255, 255]`. Fetch modes 0, 1 and 2 all
  match.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`examples`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/fetch.rs` and `src/arch/furiosa/rngd/operand.rs`, and `rngd-packed-fields.json` and `rngd-field-catalog.json` carry their contents. |
| `calling_convention` | true | The four contracts carry text, all 91 table cases carry `response == expected_response`, and all 64 lookup cases carry a field name and an expected word. |
| `usage` | true | The driver example exists, the group tally equals the declared counts, and the run reaches all 16 conversion codes and all 4 fetch modes. |
| `expected_results` | **false** | The clause `modelled` requires every case to carry `matches_model: true` and requires `cases_missing_their_model` to be empty. The evidence carries 16 entries in `cases_missing_their_model`. The other three clauses of this field hold. |
| `examples` | true | The enumeration holds, every case name is distinct, and every case carries a group. |
| `native_verified` | **false** | The clause requires `fetch_modes_verified: true`. The evidence carries `false`, because the verifier sets that flag from the same empty-miss-list condition. The run digest is pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-10"></a>

## 10. BF16, FP8, INT8 and INT4 contraction

**Run file**: `contraction.jsonl`, 1568 lines,
sha256 `65a3272dd3d42d3c726f2f655f3d54131746f140278736747e0fd0637fec6268`.
Groups: 256 each for `feed_data_type`, `mac_tree_types`, `reg_types` and their
`_matched` counterparts, 16 each for `type_conversion` and
`type_conversion_matched`.

**Verifier verdict**: `verify-rngd-contraction.py` exit 1, raised at line 228
before writing anything:

```
ValueError: feed-data-type-0-matched misses its model
```

**The property that fails**: the verifier walks every row and requires
`matches_model is True`. 526 of the 1568 rows miss. The misses fall only in the
four `*_matched` groups; all 784 plain carrier rows match.

| Group | Rows | Misses | Retired with wrong lanes | Held on a rejected launch |
| --- | --- | --- | --- | --- |
| `feed_data_type_matched` | 256 | 192 | 128 | 64 |
| `reg_types_matched` | 256 | 192 | 128 | 64 |
| `mac_tree_types_matched` | 256 | 128 | 64 | 64 |
| `type_conversion_matched` | 16 | 14 | 2 | 12 |

The first refusal, `feed-data-type-0-matched`, is a retired task whose lane
words disagree with the exact reference. Its model is `int4/twos-complement`
over `type_conversion: 1`, `widened_feed: "int5"`, `contraction_columns: 16`:

- expected lanes `[0, 1, -1, 2, -2, 3, -3, 4]`, published as
  `[0, 1, 4294967295, 2, 4294967294, 3, 4294967293, 4]`
- observed lanes `[1, 4294967257, 4294967291, 13, 13, 15, 8, 4294967273]`

The 204 held rows carry `outcome: "held"` and
`error: "RNGD task launch failed"` against `expected_outcome: "retired"`; the
322 retired rows carry no error and disagreeing lane words. Across the 526
misses the widened feed widths are `int9` 163, `int32` 163, `int5` 161,
`bfloat16` 35 and `float32` 4.

The probe's own stderr confirms the device state: seven lines of
`chip 2 reopen attempt 0: /dev/rngd/npu2dmar: operation would block`, then
`1568 contraction modes swept`, then
`Error: "526 contraction modes miss their model"`.

**Fields turned**: none.

**Field state**: all seven fields answer `false`. The blocking condition is the
same for each: `contraction_fields` calls `load('rngd-contraction.json')` and
returns `blank()` when that document is absent. This batch produced no such
document, because the verifier raised before its write. The row's second
input, `rngd-complete-acceptance-run-1.json`, is present.

Even with the document written, `expected_results` and `native_verified` would
stay false: the `modelled` clause requires every case to carry
`matches_model: true`, and 526 cases do not.

<a id="section-11"></a>

## 11. Temporal and spatial accumulators

**Run file**: `accumulators.jsonl`, 863 lines,
sha256 `d8c466165842973b8741312fa74a103b1c71e5590fa50190b4ac2cb3f3f60d51`.

**Verifier verdict**: `verify-rngd-accumulators.py` exit 0,
`{"cases": 863, "accumulators_verified": true}`. Every case carries
`matches_model: true` and `encoder_matches_model: true`.

**Fields turned**: `implementation`, `usage`, `expected_results`,
`native_verified`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/commit.rs`, and `rngd-accumulator-candidates-native.json` is present. |
| `calling_convention` | **false** | `mode_word_contract`, `block_contract` and `record_contract` all carry text, so the blocking clause is `blocks`, which requires `observed_block == model_block` on every case. See below. |
| `usage` | true | The driver example exists, the case count equals `modes_enumerated` and the sum of `family_sizes`, `axis_contract` carries text, and the case names reach both the `temporal` and the `spatial` axis. |
| `expected_results` | true | Every case carries `matches_model: true` and `encoder_matches_model: true`, `cases_missing_their_model` and `cases_missing_the_encoder` are empty, and the enumeration holds. |
| `examples` | **false** | Blocked by the same `blocks` clause. |
| `native_verified` | true | `accumulators_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

**The `blocks` clause**: 623 of the 863 cases carry an `observed_block` that
differs from `model_block`. In every one of the 623, byte 1 of the 48-byte
reduce-layer SFR block differs, under the xor mask `0xe8`: the device returns
zero at the three bits the encoder writes there. The first case,
`mode-temporal-Snoop-Nop-MatchedOnly-RoundToNearestEven-IntAddxIntAdd`, models
byte 1 as `0x40` and reads back `0x00`; the largest family,
`mode`, carries 480 of the 623.

Twelve of the 623 differ in more than one byte:

| Byte | Cases | Xor mask | Families |
| --- | --- | --- | --- |
| 0 | 4 | `0xc2` | `gap` |
| 1 | 623 | `0xe8` | all twelve families |
| 2 | 3 | `0x88` | `gap` |
| 6 | 2 | `0xff` | `tail` |
| 7 | 2 | `0xff` | `tail` |
| 40 | 2 | `0x80` | `division` |
| 41 | 3 | `0xc0` | `division` |
| 42 | 3 | `0xf0` | `division` |

The verifier accepts all 863 cases because its own model compares
`observed_block` against `expected_block`, and every one of the 623 carries
`observed_block == expected_block` and `model_block == encoded_block`. The
assembler reads the stricter pair. The two conditions disagree by exactly the
bits the SFR block does not latch.

<a id="section-12"></a>

## 12. Vector arithmetic, predicates and indexers

**Run file**: `vector-units.jsonl`, 6125 lines,
sha256 `62949a204750ed4544434bbe6208ba781eaf9c5f5500e28bdb99965a14c09cf9`.
Groups: 5120 predicate, 360 arithmetic, 314 indexer, 272 op-mode-universe,
32 argument-mode, 16 argument-mode-join, 11 fixed-point-mode.

**Verifier verdict**: `verify-rngd-vector-units.py` exit 1, raised at line 244
before writing anything:

```
ValueError: 512 cases miss their model, first: rhs_or_rf/1/0/0
```

**The property that fails**: 512 of the 6125 rows carry
`matches_model: false`. Every one of them is the same shape:

| Field | Value on all 512 |
| --- | --- |
| `group` | `predicate` |
| `target` | `rhs_or_rf` |
| `unit` | `FxpAdd` |
| `cluster` | `FixedPoint` |
| `operand_selection` | `00` |
| `op_mode` | 1 |
| `arg_mode` | 1 |
| `predicate_holds` | `true` |
| `gates_the_operand` | `false` |
| `error` | `RNGD task launch failed` |

The split is exactly `predicate_holds`. The `rhs_or_rf` port carries 1024
cases; the 512 with `predicate_holds: false` all match, and the 512 with
`predicate_holds: true` all fail to launch. The other four operand ports
(`reg0`, `reg1`, `reg2`, `acc`) carry 1024 cases each under
`operand_selection: 01`, and all 4096 match under both values of
`predicate_holds`. The six non-predicate groups match in full.

The first refusal, `rhs_or_rf/1/0/0`, carries `comparison: 1`,
`immediate: 2`, `mode_word: 4026597649` (`0xF0010111`),
`route_word: 65541` (`0x00010005`), expected lanes
`[0, 2147483646, -14, -2, 0, 2, -2147483648, -2]`, and the rule
`register-stream pair for an open rhs port`.

**Fields turned**: none.

**Field state**: all seven fields answer `false`. The blocking condition is the
same for each: `vector_unit_fields` calls `load('rngd-vector-units.json')` and
returns `blank()` when that document is absent, and this batch produced none.
The row's other two inputs, `rngd-vector-semantics.json` and
`rngd-vector-units-native.json`, are present.

Even with the document written, `expected_results` would stay false: its
`modelled` clause requires every case to carry `matches_model: true`.

<a id="section-13"></a>

## 13. All nonlinear modes and special values

**Run file**: `nonlinear.jsonl`, 296 lines,
sha256 `0dff57d75e794543be92eda8ff182c776d23208de81349a15af6eebaeb99f9e5`,
which the verifier reduces to 295 cases: 16 `fpu-mode-`, 16 `exp-mode-`,
256 `commit-conversion-` and 7 `composed-`.

**Verifier verdict**: `verify-rngd-nonlinear.py` exit 0,
`{"cases": 295, "nonlinear_verified": true}`. Every case carries
`matches_model: true` and `missed_cases` is empty.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`native_verified`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/activation.rs` and `src/arch/furiosa/rngd/float.rs`. |
| `calling_convention` | true | `mode_field_contract`, `unit_contract` and `conversion_contract` carry text, and `rngd-float-fields.json` carries route fields and the FPU conversion table. |
| `usage` | true | The driver example exists, the enumeration spans both 16-value unit mode fields, all 256 commit conversions and the composed activations, and `table_contract` and `recovery_contract` carry text. |
| `expected_results` | **false** | Blocked by the `specials` clause. See below. |
| `examples` | **false** | Blocked by the same `specials` clause. |
| `native_verified` | true | `nonlinear_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

**The `specials` clause**: the assembler requires every one of the 24
`special_values` entries of every matching case to carry
`matches: true` **and** a non-null `observed_bits`. The 288 single-step cases
hold. The 7 `composed-` cases do not: their value entries carry
`index`, `matches`, `steps` and `value`, and publish the observed word inside
each element of `steps` rather than at the entry itself. Every one of the 168
entries across those 7 cases carries `matches: true`, so the clause fails only
on the missing entry-level `observed_bits` key. The failing cases are the seven
composed activations, named `composed-relu` first.

<a id="section-14"></a>

## 14. Sparse hardware addressing

**Run file**: `sparse.jsonl`, 115 lines,
sha256 `9067cbdf53254e889b0b64c1c3d14d8f30965e5b84925eadfa69aed628733268`.

**Verifier verdict**: `verify-rngd-sparse.py` exit 0,
`{"cases": 115, "sparse_verified": true}`, with the probe reporting
`sparse cases 115 misses 0`.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/addressing.rs` and `src/arch/furiosa/rngd/task.rs`. |
| `calling_convention` | true | `iterator_contract`, `opcode_contract` and `index_contract` carry text, and the named task builder is a function the crate defines. |
| `usage` | true | The driver example exists, the case count equals `modes_enumerated`, and the case names reach the gather, scatter, CSR, CSC, dual and product families. |
| `expected_results` | true | Every case carries `matches_model: true`, `unmodelled_iterations: 0` and `observed_rows == model_rows`, and `compressed_contract` carries text. |
| `examples` | true | The enumeration, the six families and the walk all hold. |
| `native_verified` | true | `sparse_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-15"></a>

## 15. Training gradients and updates

**Run file**: `training.jsonl`, 49 lines,
sha256 `818ad333988151a4bc8f65766aa5e950d770a44eeab91e747c3c2bd440fb0120`.

**Verifier verdict**: `verify-rngd-training.py` exit 0,
`{"cases": 49, "training_verified": true}`, with the probe reporting
49 training modes over 841 kernels and 277 checked values.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/training.rs`. |
| `calling_convention` | true | `matrix_contract`, `update_contract` and `vector_contract` carry text, and every case carries the same declared `window`. |
| `usage` | true | The driver example exists, the case count equals `modes_enumerated` and the sum of the family lists, the families reach `update`, a gradient family and a loss family, and `coverage_contract` carries text. |
| `expected_results` | true | Every case carries `matches_model: true`, every check carries `matches: true`, at least one check is exact, every descending case holds its descending rule, `failures` is empty and `loss_contract` carries text. |
| `examples` | true | The enumeration holds, every check matches, and the evidence carries a summary. |
| `native_verified` | true | `training_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-16"></a>

## 16. FFT

**Run file**: `fft.jsonl`, 68 lines,
sha256 `4145cbd4029fb9e4181399bb5af49876a1b4d52eea8eccc86664653a8b74bc36`.

**Verifier verdict**: `verify-rngd-fft.py` exit 0,
`{"cases": 68, "modes": 68}`. The evidence carries `fft_verified: true`,
`modes_enumerated: 68` and `hermitian_cases: 16`.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`, `examples`, `native_verified`. Six of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/compute.rs`. |
| `calling_convention` | true | `schedule_contract` and `real_domain_contract` carry text, and every case carries a task digest, a positive butterfly group count, a positive device operation count and an arena base. |
| `usage` | true | The driver example exists, the enumeration spans both domains, both directions, radices 2, 4, 8 and 16, and at least nine power-of-two sizes, and `mode_space` and `arena` carry text. |
| `expected_results` | true | Every case carries `matches_reference: true`, its maximum absolute error inside its own tolerance and, where present, its Hermitian gap inside the same bound; the Hermitian case count equals `hermitian_cases`; `tolerance_contract` carries text. |
| `examples` | true | The enumeration holds and every case publishes an observed head as long as its expected head. |
| `native_verified` | true | `fft_verified: true`, run digest pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-17"></a>

## 17. Multi-PE and multi-card execution

**Run file**: `multi-pe.jsonl`, 5071 lines,
sha256 `ea6d74c34f3d6625845f63ab34ac8aee9c1ad2ef8b228ddc7584908839d68adc`,
which the verifier reduces to 5070 cases over cards 2 and 3, 2534 modes per
card plus two card-to-card directions.

**Verifier verdict**: `verify-rngd-multi-pe.py` exit 1. The verifier writes its
evidence and then refuses:

```
{"cases": 5070, "misses": 65, "recomputation_failures": 0,
 "multi_pe_verified": false}
```

**The property that fails**: 65 rows carry `matches_model: false`.

- 64 rows in the `trampoline` phase, 32 on chip 2 and 32 on chip 3. They are
  the cases `trampoline-complete-dma-id0` through
  `trampoline-complete-dma-id31`, each once per card, all carrying
  `operation: "0x300"`, the rule
  `a-completion-id-answers-once-a-request-carries-it`, the expectation
  `the staged request carries the tag, the trampoline answers and the task
  publishes its marker`, and the observation
  `missing or mismatched IPC completion`. The remaining 6 trampoline rows,
  3 per card, match.
- 1 `run-summary` row, which republishes the same count as
  `misses: 64` and carries `matches_model: false` itself.

Every other phase matches in full: 2048 request-word, 1568 address-helper,
512 remote-window, 272 dram-entry, 256 peer-selector, 256 message-send,
40 shared-field, 28 fusion, 16 slot-mask, 2 message-loopback and 2
card-to-card rows.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`examples`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/transport.rs`. |
| `calling_convention` | true | `aperture_contract`, `request_word_contract`, `fusion_contract` and `ipc_contract` carry text, and every request-word case carries an observed string, a DMA tag id and a profile id. |
| `usage` | true | The driver example exists, the enumeration holds over two cards and 2534 modes, and both card-to-card directions and a positive message-send count are present. |
| `expected_results` | **false** | The `symmetric` clause holds: both cards publish the same 2534 case names. The `modelled` clause fails on four of its five sub-clauses: not every case carries `matches_model: true`, `miss_count` is 65 rather than 0, `missed_cases` carries 65 entries, and the `trampoline` phase carries `misses: 64`. `recomputation_failures` is empty. |
| `examples` | true | The enumeration, the symmetry and the `rngd-network-native.json` receipts all hold. |
| `native_verified` | **false** | The clause requires `multi_pe_verified: true`. The evidence carries `false`. The run digest is pinned. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

<a id="section-18"></a>

## 18. Full model architectures and checkpoint encodings

**Run file**: `architectures.jsonl`, 34 lines,
sha256 `1b2e49fddecd3716b11d2474331c8c3614bf14b24bcfad7475deff6c03e6b3e1`.
The probe itself ended on
`Error: Invalid("synthetic checkpoint tensor is absent")`.

**Verifier verdict**: `verify-rngd-architectures.py` exit 1, raised at line
1245 inside `confirm_source()`, which runs before the verifier opens the run
file at all:

```
ValueError: model.rs declares other axes
```

**The property that fails**: `confirm_source()` derives the architecture table
from `src/arch/furiosa/rngd/model.rs` and requires it to equal the table pinned
in the verifier. All three comparisons disagree.

Six of the twelve axes gained values in `model.rs` that the verifier's table
does not carry:

| Axis | Pinned | Derived from `model.rs` | Added |
| --- | --- | --- | --- |
| `head_norm` | 3 | 6 | `rms-norm-unit-offset`, `rms-norm-with-value`, `rms-norm-projection` |
| `residual_form` | 5 | 6 | `alt-up-per-layer` |
| `feed_forward` | 7 | 8 | `mlp-gelu-tanh` |
| `rotary` | 9 | 12 | `long-rope`, `interleaved`, `interleaved-local-only` |
| `mask` | 4 | 5 | `sliding-window-pattern` |
| `attention_scale` | 3 | 4 | `unit` |

The other six axes agree. The case list grew from 36 pinned to 51 derived, with
fifteen new cases: `gemma-multi-head-unit-offset`,
`gemma3-bidirectional-embedding`, `gemma3n-altup-per-layer`,
`phi2-qk-layernorm`, `phi2-gelu-tanh`, `phi2-qk-layernorm-gelu-tanh`,
`phi3-long-rope`, `phi3-long-rope-causal`, `stablelm-parallel-qk-norm`,
`stablelm-pre-norm-qk-norm`, `nemotron-partial-rotary`,
`dynamic-ntk-grouped-query`, `granitemoe-routing`,
`qwen3moe-query-key-norm-routing` and `glm4-moe-shared-routing`. One catalog
name prefix changed: `qwen3.8-flash-next` now maps to
`qwen3moe-query-key-norm-routing` rather than `qwen3-next-gated-recurrent`.

The run is short of its own table independently of that: it carries 34 of the
51 derived cases, missing eleven architecture cases and all six
`encoding-*` cases. Of the 34 recorded, 2 carry `matches_model: true`
(`granite-scaled-residual` and `granitemoe-shared-expert`), 2 carry no verdict
at all (`olmo2-post-norm` and `gemma3n-altup-per-layer`, both ending on
`head normalization weight length disagrees`), and 30 carry
`matches_model: false` with a maximum absolute logit difference above the
`0.015625` tolerance, reaching `3.0400390625`.

**Fields turned**: none.

**Field state**: all seven fields answer `false`. The blocking condition is the
same for each: `architecture_fields` calls `load('rngd-architectures.json')`
and returns `blank()` when that document is absent, and this batch produced
none. The row's other three inputs, `rngd-model-coverage.json`,
`rngd-model-fixtures.json` and `ollama-catalog.json`, are present.

<a id="section-19"></a>

## 19. Matched published-model performance

**Run file**: `performance.jsonl`, 60 lines,
sha256 `a676d5b071aeb00161d581010fb8efe7bea7f048e41eb89732097f2975dd75e0`.

**Verifier verdict**: `verify-rngd-performance.py` exit 0,
`{"cases": 60, "unreached": 0}`. The evidence carries
`performance_verified: true`, `required_cases: 60`, an empty
`claims_unreached` and a `claims_reached` list equal to the full
claim-by-metric-by-clock product.

**Fields turned**: `implementation`, `calling_convention`, `usage`,
`expected_results`. Four of seven.

| Field | State | Condition |
| --- | --- | --- |
| `implementation` | true | The evidence names `src/arch/furiosa/rngd/benchmark.rs`. |
| `calling_convention` | true | `boundary_contract` and `clock_contract` carry text, the named task builder is a function the crate defines, and every case carries `matches_measurement_model: true`, `schedule_holds: true`, `launches_retired == launches_planned`, `device_span_inside_host_span: true` and a positive device counter frequency under the device clock. |
| `usage` | true | The driver example exists, the 60 case names equal the 60 required claim triples, and every target in `rngd-published-performance.json` carries an HTTP source URL, a source excerpt, a conditions object and a missing-conditions list. |
| `expected_results` | true | Every case carries a positive observed rate, a positive published rate, a numeric ratio and a positive per-stream target; `claims_unreached` is empty and `claims_reached` equals the required set; `claim_contract` carries text. |
| `examples` | **false** | Blocked by the `matched` clause. See below. |
| `native_verified` | **false** | Blocked by the same `matched` clause. `performance_verified`, `reached` and the run digest all hold. |
| `vm_verified` | **false** | The QEMU gate of section 4. |

**The `matched` clause**: the assembler requires every target in
`rngd-published-performance.json` to carry a non-null `native_measurement` and
`passed: true`. Both targets carry `native_measurement: null` and
`passed: false`:

| Target | Metric | Published | State |
| --- | --- | --- | --- |
| `qwen3:32b` | `decode_tokens_per_second` | 1100 at batch 32 over 4 cards | `native_measurement: null`, `passed: false` |
| `gpt-oss-120b` | `time_per_output_token_ms` | 5.8 ms over 2 cards | `native_measurement: null`, `passed: false` |

Both carry the scope line `Published reference; native reproduction pending`.
This file is not a product of the probe batch, so the batch turns neither
field. The `numeric` sub-clause holds on the `qwen3:32b` target alone, which
carries both a positive `published_tokens_per_second` and a `chart_sha256`.

<a id="section-20"></a>

## 20. Command index

Each verifier ran once, over its own run file, with its output held away from
the reference directory:

```
python3 hack/polytime/furiosa-npu/verify-rngd-<name>.py \
  /mnt/build/polytime-npu-work/runs/<name>.jsonl \
  --output /mnt/build/polytime-npu-work/runs/<name>-evidence.json
```

for `<name>` in `fetch-modes`, `contraction`, `accumulators`, `vector-units`,
`nonlinear`, `sparse`, `multi-pe`, `architectures`, `performance`,
`pcie-transport`, `register-file`, `training` and `fft`.

The assembler ran three times, each with its output held away from the
reference directory:

```
python3 hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py \
  --references /mnt/build/polytime-npu-work/assemble/baseline \
  --output /mnt/build/polytime-npu-work/assemble/baseline-requirements.json

python3 hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py \
  --references /mnt/build/polytime-npu-work/assemble/overlay \
  --output /mnt/build/polytime-npu-work/assemble/overlay-requirements.json

python3 hack/polytime/furiosa-npu/assemble-rngd-hardware-coverage.py \
  --references contrib/polytime-machine-npu/tests/reference \
  --output /mnt/build/polytime-npu-work/assemble/ondisk-requirements.json
```

The three runs answer 14, 64 and 64 of the 105 fields, and the overlay and the
on-disk runs agree field for field on all fifteen rows.
