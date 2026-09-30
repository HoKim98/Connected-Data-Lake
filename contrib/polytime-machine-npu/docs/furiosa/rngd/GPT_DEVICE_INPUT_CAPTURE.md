# GPT cold device inputs

Own captures: `/mnt/build/polytime-goal3-gpt/root-cold-device-input`.
The clear-cache guest and shared-plan native runtime served the same88-token
prompt in the established VM. Three timed choices match the supplied FXB;
the cold choice has matching IDs/message and differing probabilities.

At the first MoE entry, capture CPU attended88×4096 BF16 and hidden88×2880.
The native callback receives RDI=argument-file pointer, RSI=guest base.
Read45 u64 at `RSI + *(u64*)RDI`; attended/hidden are words0/1.
First tokenwise words14/15 expose Query/hidden and11/12 expose K/V.
Read CPU outputs at the callback return.

Break on libc ioctl while the first tokenwise and following MoE execute.
Request0xc0104e40 is D2H,0xc0104e41 is H2D. RDX points to `[count, pointer]`;
each array entry is `[source,destination,length]`, three little-endian u64.
Map channel file descriptors through this gateway PID's `/proc/PID/fd`.
Match host span bytes to the captured first row for each chip partition.

First hidden local-DMA base is0xc020404000 on chips0/1. Chip0 supplies
64×5760B,chip1 supplies24×5760B. First MoE attended base is0xc02049e000
on all four chips; each supplies88×2048B of column-partitioned values.
After MoE completion, pause before the next attention and read these spans
with `os.pread` on `/dev/rngd/npuNch0`; the driver adds its reserved region.
These addresses belong to this allocation and change with the deployment.

Every captured HBM byte matches its corresponding CPU input. Hidden also
matches the earlier warm first hidden. Attention differs in89905 BF16 values
within chip0's1024 columns; chips1..3 match exactly. The following MoE then
differs across all88 rows. Warm clear-cache captures match every earlier
first-layer Prefill and Decode tensor exactly. The cold boundary therefore
varies with initialization; the current attention input capture resolves
the earlier boundary directly.

The later full-width peer counter initialization restores the initial and
repeated complete choices; see [GPT_PEER_COUNTER_RESULT.md](GOAL_STATUS_20260930.md).
