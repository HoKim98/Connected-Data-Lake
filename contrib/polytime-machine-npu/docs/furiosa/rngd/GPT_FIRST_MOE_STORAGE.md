# GPT first MoE cold storage boundary

Own captures reside at `/mnt/build/polytime-goal3-gpt/root-cold-produced` and
`root-warm-produced`. At the first three marker returns, each directory holds
prefill/decode first Query, hidden, K, V; Attention output; and mid Query,
hidden, K, V. Read BF16 elements as little-endian U16 for exact comparison.

| Prefill tensor | BF16 differences | Affected token rows |
| --- | ---: | --- |
| First Query, hidden, K, V | 0 | all88 equal |
| First Attention output | 0 | all88 equal |
| First MoE Query | 22930 | 74..79 |
| First MoE hidden | 15993 | 74..79 |
| First MoE K | 2768 | 74..79 |
| First MoE V | 2960 | 74..79 |

The following one-token Decode returns identical first Query, hidden, current
K/V, Attention, and mid Query/hidden. Its mid cache retains the six earlier
Prefill rows. This localizes the initial difference before layer1 attention.

Capture with the resident callback's RDI argument-table pointer and RSI guest
base. First words14/15 are Query/hidden,11/12 are K/V,17 is rows,23 is end.
Attention word6 is output,8 is rows. Mid words28/29 are Query/hidden,25/26 are
K/V,32 is rows,44 is end. Break at each callback return before guest resumes.
Widths are4096 Query/Attention,2880 hidden,512 K/V BF16 elements per row.
Detach after the first mid Decode return; timed requests then run normally.

The following shared-backing and constant-partition captures narrowed the
boundary to first-MoE chip1 rows64..87 with identical HBM inputs. The own
bootstrap retained earlier upper bytes in peer synchronization counters.
Full64-bit counter initialization restores every captured tensor and all
four complete choices; see [GPT_PEER_COUNTER_RESULT.md](GOAL_STATUS_20260930.md).
