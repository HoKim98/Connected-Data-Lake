# GPT initial MoE boundary after constant partition loading

The initial request retains matching IDs/message and differing probabilities.
Own captures are `/mnt/build/polytime-goal3-gpt/root-cold-attention-input`;
the warm comparison is `root-warm-clear-cache` in the same directory.

| Tensor | BF16 differences | Rows |
| --- | ---: | --- |
| First Query,hidden,K,V | 0 | all88 equal |
| First Attention | 0 | all88 equal |
| First MoE Query | 96298 | 64..87 |
| First MoE hidden | 68361 | 64..87 |

Capture native callback returns using the argument words documented in
[GPT_FIRST_MOE_STORAGE.md](GPT_FIRST_MOE_STORAGE.md). At libc ioctl entry,
decode0xc0104e40/41 as D2H/H2D; RDX holds `[count,pointer]`, followed by
24-byte `[source,destination,length]` entries. Resolve FDs with `/proc/PID/fd`.
After first Attention completion, read the saved HBM spans with `os.pread`
on `/dev/rngd/npuNch0`. Store concatenated bytes and their chip/address/lengths.

All1408000 first-stage D2H bytes match the CPU download buffers. All67712
Attention H2D bytes match the CPU upload buffers. The files are
`first-download-{host,device}.bin`, `attention-upload-{host,device}.bin`,
and their `*-spans.json` lists. First MoE owns rows0..63 on chip0 and64..87
on chip1. This capture places the initial difference at the first MoE;
[GPT_PEER_COUNTER_RESULT.md](GOAL_STATUS_20260930.md) records its resolution.

The later `root-{cold,warm}-moe-stack` captures retain221364224 HBM bytes.
Both runs use identical first-MoE argument addresses and identical complete
524288-byte Attention and368640-byte hidden inputs on every chip. Cold
Query/hidden repeat the preceding cold values exactly. The shared stack's
first88×5760 bytes equal the corresponding returned MoE hidden tensor.
