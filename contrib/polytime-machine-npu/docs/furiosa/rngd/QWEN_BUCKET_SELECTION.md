# Qwen tokenwise bucket selection

2026-09-29, SDK3 official serving and the own gateway used the same VM.
The prompt contained 48 tokens. Official generation with max_tokens=1 left
the last-tokenwise 1024 image in PE0 SPM. With max_tokens=2, it left the
last-tokenwise 128 image. Thus this prefill uses T1024 and decode uses T128.

The official PEOS maps task code at physical SPM+0x100000. Management Image
base is 0xffffffc010000000. Its pointer at +0x836e08 names PE0 SPM.
The running server held `/dev/rngd/npu0pe0-3` throughout these reads.
Use [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)'s ID100 READ32 command with that
active group handle, then read four words at SPM+0x100000.

| T | First 16 task bytes |
| --- | --- |
| 128 | `e5110014fd7bb6a9fd030091f35301a9` |
| 1024 | `aa340014fd7bb6a9090096d208144092` |

These bytes equal the public target EDF `Npu.task_binaries_map.binaries`
prefixes for the corresponding last-tokenwise buckets. The first u32 is
the entry branch: 0x140011e5 for T128 and 0x140034aa for T1024.
`examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py::decode` reads
these EDF CBOR objects after their first 8 bytes. A returned Blob offset
plus 8 locates its original file bytes.

The generic deployment ABI `bucket_words` supplies minimum compiled scalar
extents. `if_greater` takes `[lhs,rhs,then,else]`; source tensor extents retain
their actual sizes. Qwen first/mid/last use argument words 17/24/14:

```json
{"bucket_words":{"17":{"if_greater":[{"word":17},1,1024,128]}}}
```

`offload.rs::scalar_compatible` applies this constraint before the existing
smallest-fitting-bucket selection. Prefill actual extents above 1024 select
the next fitting supplied bucket. The ordinary source and call markers
retain their original target-independent tensor semantics.
