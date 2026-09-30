# GPT SDK3 prefill and extension schedule

On2026-09-29 UTC, the same64-vCPU/104-GiB VM served the own linked
`/mnt/build/polytime-goal2-gpt/compiled-gpt-legacy.fxb` through SDK2026.3.
Set `RUST_LOG=debug` on the command in [GPT_SDK3_SERVE.md](GPT_SDK3_SERVE.md).
The root capture is VM `/tmp/root-gpt-official-cache.log`.
Use the existing host benchmark script with `--warmup0 --count2 --tokens1`,
spelling each flag and value as separate shell arguments. Then request16 tokens.
Labels `gpt-sdk-prefix-schedule` and `gpt-sdk-prefix-schedule-decode` preserve
the responses under the20260929T090842 gateway experiment directory.

| Request phase | Actual inputs | Attention B,A,K | Tokenwise T |
| --- | ---: | --- | ---: |
| Fresh Prefill | 88 | 1,128,0 | 256 |
| Extend after87 cached tokens | 1 | 1,256,128 | 256 |
| Each generated-token Decode | 1 | 1,128,127 | 4 |

Composer messages expose `ComposedTask.attention_tasks[].bucket` and
`tokenwise_task.bucket`. The preparation action builder reports bucket total
size128 for both Prefill and Extend, with actual lengths88 and1 respectively.
Extend carries `remaining_input_ids:[173781]`, cache indices1 through87, and
`valid_logit_range:0..1`. The fresh request selects `valid_logit_range:87..88`.
Usage reports cached_tokens0 followed by87. The later16-token request uses
one Extend followed by15 Decode operations.

Native SDK3 ELF RO0x504544 contains the encoded Prefill selection message.
PC0x2696704 references it; formatter0x288a100 reads BucketMeta fields at
offsets0,0x10,0x18. The ordinary loader metadata supplies the bucket shapes.

The VM uses Asia/Seoul: this capture's prompt date is2026-09-30 while UTC is
2026-09-29. Use a common process timezone for a new cross-server value pair.
These captured requests establish scheduling independently of the prompt date.
[GPT_PREFIX_NUMERICS.md](GPT_PREFIX_NUMERICS.md) locates the gateway's T4
continuation discrepancy inside the first MoE stage. The current guest reuses
its Decode allocation and evaluates the full prompt before generation.
