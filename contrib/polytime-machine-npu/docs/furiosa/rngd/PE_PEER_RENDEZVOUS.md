# PE peer rendezvous initialization

Primary PE runtime image:
`/mnt/build/polytime-own-runtime/primary-peos-image.bin`.
Read its initialization loop with:

```sh
aarch64-linux-gnu-objdump -D -b binary -m aarch64 \
 --start-address=0x7734 --stop-address=0x775c \
 /mnt/build/polytime-own-runtime/primary-peos-image.bin
```

At0x7734/0x7744, W8 becomes0x4003f8; W9 becomes64.
The loop at0x774c writes one zero byte, adds0x400 to X8, decrements X9,
and continues through64 slots. These bytes occupy the final word of each
1024-byte SQ region. Host SQ transport uses the preceding127 eight-byte slots.

The GPT Mid T256 chip0/cluster0 entry at0x36dc4 uses these rendezvous
addresses. At0x36f70..0x36fec it constructs a peer address from
`0x40804003f8`, virtual chip ID, and cluster ordinal. It passes a logical
counter from0xfc800 plus9 to its synchronization operation. The local
counterpart starts from0x4003f8 and chooses the other cluster's1024-byte slot.
Extract this object from `mid_tokenwise_moe_tw256.edf` using the EDF decoder;
the own extraction is `root-mid256-chip0-cluster0.bin` in the GPT build folder.

Compiled synchronization at0x39aec..0x39b00 reads the complete64-bit slot
and accepts `counter >= target`. The initial byte-width implementation left
value27904 (`0x6d00`) in four slots per active PE before the first request.
Read only active PE0/4 queue RAM through PCI BAR2: offset=`PE*512MiB+4MiB`;
slot i is the little-endian u64 at0x3f8+i*0x400. All eight lead PEs retained
these upper counter bytes after the primary-style byte clear.

`runtime/pe_bootstrap.rs::emit` therefore initializes all64 complete u64
counters after0xfc800/+8 and before serving host commands. DSB completes
the stores. This starts the logical and peer-visible counters together.
The primary byte clear alone preserves earlier upper counter bytes in the
authored warm-boot path; the full-width store resolves that initial state.
With the full-width image, a direct pre-request read returned zero for all
512 slots across PE0/4 on all four chips.
