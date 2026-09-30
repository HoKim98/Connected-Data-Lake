# GPT legacy runtime buckets

On2026-09-29, the supplied legacy FXB
`gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb`
ran through SDK3 on the64vCPU/104GiB/Linux7.0.0-30/Q35/IRQsplit VM.
The client ran on the NPU host and requested the integers1 through100,
temperature0, top-five log probabilities, and returned token IDs.
The prompt contained88 tokens, including the live2026-09-29 Harmony date.

With max_tokens1, active PE0 task bytes began
`1adf0014060096d2072080d2e601a0f2`.
They equal `last_tokenwise_moe_with_lm_head_tw256.edf` byte60 onward.
With max_tokens16, the final task began
`a1680014fd7bb8a9070096d2e701a0f2`, matching the T4 object.
These observations select T256 for this prefill and T4 for decode.

Read the task only while the model process owns its PE group file.
The management Image base is `0xffffffc010000000`.
Read u64 at Image+`0x836e08` to obtain the PE0 SPM pointer.
The SDK3 task occupies physical SPM+`0x100000`.
Read four32-bit words there with management ID100 and compare their
little-endian bytes to the selected EDF's `binaries` arena.
[MANAGEMENT_SFR.md](MANAGEMENT_SFR.md) contains the complete ioctl layout.
For these last-tokenwise objects, the arena begins at EDF byte60.
