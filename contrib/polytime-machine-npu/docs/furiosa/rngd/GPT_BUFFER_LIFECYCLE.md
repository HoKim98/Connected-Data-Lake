# GPT logits buffer and asynchronous transfer lifetime

## Primary inputs and address convention

This map uses the installed native ELF and Python files as primary inputs.
The SDK 2026.3 files came from the NPU host's installed package directory.
The b7 ELF has virtual `.text` addresses equal to file offsets plus `0x1000`.
Its `.data.rel.ro` addresses use file offsets plus `0x2000`; `.rodata` uses file offsets directly.
Addresses below are ELF virtual addresses, with PC naming individual instructions.

| Input | Local primary path |
| --- | --- |
| SDK 2026.3 native | `/mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so` |
| SDK 2026.3 API | `/mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/api.py` |
| SDK 2026.4 b7 native | `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so` |
| Legacy model | `/mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb` |
| Source linked model | `/mnt/build/polytime-goal2-gpt/compiled-gpt-legacy.fxb` |

The remote installed SDK root is `/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages`.
SDK 2026.3 `api.py:430–447` passes the model path, device/DP/PP configuration, I/O memory budget,
scheduler, tokenizer, JIT configuration, and FXB path to `NativeLLMEngine`.
Its package metadata names kernels, native-common, and TCC 2026.3; torch uses 2.10.0.
The legacy 297-stage FXB carries first/mid/last/full/sliding roles supported by installed b7.
The 372-stage RC0 FXB includes 11 sampler-role stages and uses a separate SDK contract.

## Shared state and access gate

The host buffer points to shared ownership state at buffer `+0x10`.
The shared state's signed `i32` at `+0x10` counts access leases.
CPU access decrements this counter; I/O access increments it.
Both SDK releases use the same sign gate and atomic compare/exchange rule.

| Operation | SDK 2026.3 primary | b7 primary | Arithmetic and branch |
| --- | --- | --- | --- |
| CPU access | `0x7e253b0` | `0x84cbb80` | `state <= 0`: CAS `state - 1`; `state > 0`: access error |
| I/O access | `0x7e25450–0x7e2545f` | `0x84cba30` | `state >= 0`: CAS `state + 1`; `state < 0`: access error |
| b7 D2H descriptor access | wrapper `0x84cc070` | call `0x84cc0e1 → 0x84cba30` | acquire I/O lease, then construct scatter descriptor |

SDK 2026.3 CPU success stores `-1` in the result tag and the buffer pointer at result `+8`.
Its failed CPU branch at `0x7e253db` stores error tag 5.
b7 CPU success stores byte `0xff`; its error adds the requested access kind, observed state,
buffer address, extent, and the diagnostic string at RO `0xa160fa`.
The diagnostic describes positive state as `IO submissions in flight (count = state)`.
Thus observed `state = 1` describes one retained I/O lease at the CPU access instruction.

The two independent atomic counters serve distinct purposes:

| Instruction form | Purpose |
| --- | --- |
| `lock dec DWORD PTR [shared + 0x10]` | release an I/O lease |
| `lock dec QWORD PTR [arc]` | release shared allocation ownership |

The lease decrement precedes the allocation-ownership decrements.
The 24-byte I/O guard stores its shared-state pointer in its first word.

## Logits extent and active CPU access

Legacy last-tokenwise bucket 4 publishes BF16 `[4, 201088]` through tensor 3342.
The original Copy maps device 3323 to host 3342 with four chip regions of 402176 bytes.
Host bases are `0, 402176, 804352, 1206528`; total size is `1608704` bytes.
This extent equals `4 * 201088 * 2` and matches the observed `BufferInUse` size.

b7 host BF16 view `0x278e880` calls GOT `0xa8dbdf8` at PC `0x278e90f`.
That relocation selects wrapper `0x84cbcd0`, which calls CPU accessor `0x84cbb80`.
Its failure branch `0x278eb36` uses the source location at `0xa553fa8`;
PC `0x278eb84` reaches `furiosa-generator/src/tensor.rs:179:53`.
The frontend then calls rank-2 sampling at `0x2aaea7b → 0x2c37c90`.
The temperature-zero branch is `0x2c37da3 → 0x2cefa70 → 0x26f1840 → 0x2f99070`.
That final routine performs CPU argmax using BF16 order keys.
Request splitting selects each request's actual final row `T - 1`; bucket extent remains a separate quantity.
See [SAMPLING_RUNTIME.md](SAMPLING_RUNTIME.md) for row slicing and BF16 sampling addresses.

The source image marks five portable GPT callables.
Legacy linking uses four roots: first 7, mid 7, last 7, attention 276.
The source sampler remains a fifth marked callable outside this 297-stage serving schedule.
The active HTTP path therefore includes the installed runtime's CPU sampling operation.
See [GPT_PE_OBJECTS.md](GPT_PE_OBJECTS.md) for source entry words and the 297 EDF bindings.

## D2H construction: error releases collected leases

The b7 stream source path lives at RO `0x5342ad`.
Trace metadata `0xa821af0` names `context/stream.rs:273:5`;
`0xa821b08` points to RO `0xa17618`, the 11-byte `Stream::d2h` name.
PC `0x84f0159` calls typed collection helper `0x8514460`.
The helper's result carries discriminant 0 for the collected batch and 1 for an error.

| Step | Primary call/field |
| --- | --- |
| Construct per-device transfers | `0x85144e6 → 0x84d0cd0` |
| Iterate D2H requests | `0x84d0d87 → 0x8508c10` |
| Build one scatter descriptor | `0x8508ca1 → 0x85256d0` |
| Acquire its I/O guard | `0x85259fd → GOT 0xa8f53c0 → 0x84cc070 → 0x84cba30` |
| Store an iterator error | `0x8508cb6–0x8508d2a`, copying the 72-byte error into its collector |
| Collector error branch | `0x8514507`, error byte differs from `0xff` |
| Release collected batch | `0x8514546 → 0x84d8600` |
| Return typed error | discriminant 1 at `0x851453a`, return at `0x8514556` |

The successful collection branch transfers the batch into result `+8` at `0x8514561`.
`Stream::d2h` then calls `0x84f0258 → 0x84ee1b0`, the stream enqueue routine.
The separate H2D iterator uses `0x8508e00 → 0x8525c10` and GOT `0xa8f53b8 → 0x84cbd30`.
These D2H and H2D wrapper addresses preserve their direction-specific scatter layouts.

## Descriptor destruction and counter release

| Container | Drop chain and geometry |
| --- | --- |
| Collected batch | `0x84d8600`: up to four inline `0x498`-byte elements, count at `+0x1260` |
| Per-device element | `0x84d8850`: up to two inline `0x248`-byte descriptor groups |
| Descriptor group | `0x84d8960`: up to four inline `0x90`-byte DMA descriptors |
| DMA descriptor enum | `0x84ea930`: dispatch via RO jump table `0xa17348` |
| Single guard descriptor | `0x84ea740`; shared pointer `+0x48`, lease decrement PC `0x84ea79e` |
| Multiple guard descriptor | `0x84ea9bd → 0x84eaa14 → 0x84edec0`; lease decrement PC `0x84edefc` |
| Single guard value | `0x84eb040`; lease decrement PC `0x84eb04a` |
| Guard vector | `0x84c6a00`; lease decrement PC `0x84c6a3c` for each 24-byte item |

The multi-guard vector fields are capacity `+0`, pointer `+8`, length `+0x10`.
The descriptor also owns offset/length/scatter arrays, which its drop routine releases.
The explicit collected-error path reaches lease release through this complete container chain.

## Accepted submission: closure, future, and error cleanup

`Stream::enqueue` calls `0x84ee565 → 0x84fb560`.
Its queue-rejection branch calls `0x84fb604 → 0x84d8600`, releasing the input batch.
The accepted branch iterates `0x84d2b60 → 0x84d79c0 → 0x84fb3f0 → 0x84d2600`.
Each descriptor group moves into the callable constructed at `0x84fb040`.

| Object | Primary layout/dispatch |
| --- | --- |
| Submission closure | size `0x260`, align 8, vtable `0xa823068` |
| Closure drop | relocation `0xa823068 → 0x84fc2f0` |
| Closure invocation | relocation `0xa823080 → 0x8500450` |
| Async transfer future | size `0x1a20`, align 8, vtable `0xa8230a8` |
| Future drop | relocation `0xa8230a8 → 0x84fc3e0` |
| Future poll | relocation `0xa8230c0 → 0x84fd9b0` |

Closure invocation copies its `0x248`-byte descriptor group into the future before returning it.
Closure drop first calls `0x84fc2fb → 0x84d8960`, then releases stream allocation ownership.
Future drop reads state byte `+0x1a18`; its initial-state descriptor drop is
`0x84fc435 → 0x84d8960`, while an active-state branch uses `0x84fc40e → 0x84d8960`.
The future also owns an inner pending operation, which `0x84fc45f → 0x84fc360` releases.

Future poll dispatches on byte `+0x1a18` at `0x84fda03`.
The collected-operation success branch reaches `0x84ff428 → 0x84d8960`.
The operation-error branch `0x84ff32a` saves the error, releases remaining descriptors,
then calls `0x84ff579 → 0x84d8960` before constructing the returned error state.
PC `0x84ff5e4` marks the returned error as initialized at future `+0x1a11`.
Unwinding also reaches descriptor-group drop at PCs `0x84ff792`, `0x84ff891`, and `0x84ffb36`.
These addresses establish cleanup ordering for the installed future's static branches.
The observed request's retained guard owner requires its concrete live object/address association.

## Actual io_uring setup flags

Both installed SDKs initialize `io_uring_params` to zero, then set `flags = 2` and `sq_thread_idle = 1000` ms.
Linux `io_uring.h` assigns IOPOLL bit 0 and SQPOLL bit 1; the resulting ring uses SQPOLL with IOPOLL bit 0.
The builder preserves the 120-byte params at offset 0 and queue entries at `+0x80` through syscall 425.

| Stage | SDK 2026.3 | b7 |
| --- | --- | --- |
| Device runtime constructor | `0x7e0c250` | `0x851acd0` |
| Zero params | PC `0x7e0c282 → GOT 0xa293798 → 0x80f20a0` | PC `0x851ad04 → GOT 0xa8ee0b0 → 0x870b060` |
| Set flags 2 | PC `0x7e0c288`, params `[rsp+0x138]`, flags `[rsp+0x140]` | PC `0x851ad0a`, params `[rsp+0x130]`, flags `[rsp+0x138]` |
| Set SQ idle 1000 | PC `0x7e0c290` | PC `0x851ad12` |
| Config queue entries | `[rbx+0x5c] → builder+0x80` at PC `0x7e0c346` | `[rbx+0x28] → builder+0x80` at PC `0x851adc8` |
| Construct runtime | `0x7e0c363 → 0x80f47e0 → 0x80ef910` | `0x851ade5 → 0x870b0d0 → 0x87061f0` |
| Copy params and setup | `0x80f2280 → 0x812c6f0` | `0x8708b00 → 0x8742e90` |

The enter wrappers `0x812c760` and `0x8742f00` read setup bits 0/1 when choosing syscall 426 enter flags.
The current team's direct original-driver map links this SQPOLL configuration to asynchronous DMABUF completion:
`stop_request` updates `req->result`, then completion returns that result. Its separate IOPOLL branch
retains a local success return selected before `stop_request`. SDK3 and b7 keep the same observed setup bits.

## Completion boundary and serving observations

The queued-background-DMA message at RO `0x5fd048`, referenced by PC `0x2af4c82`,
describes a D2H copy operation whose completion retains a pinned transaction.
It concerns the background transfer path; the logits lease chain above uses its own concrete descriptors.

## Reproduce the primary map

```sh
objdump -d -M intel --start-address=0x7e253b0 --stop-address=0x7e254b0 /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
objdump -d -M intel --start-address=0x84cba30 --stop-address=0x84cbcd0 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -M intel --start-address=0x8514460 --stop-address=0x8514585 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -M intel --start-address=0x84fc3e0 --stop-address=0x84fc49d /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -M intel --start-address=0x84ff32a --stop-address=0x84ff5f5 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -M intel --start-address=0x7e0c250 --stop-address=0x7e0c369 /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
objdump -d -M intel --start-address=0x851acd0 --stop-address=0x851adeb /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
readelf -rW /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so | rg 'a8f53c0|a823068|a823080|a8230a8|a8230c0'
```
