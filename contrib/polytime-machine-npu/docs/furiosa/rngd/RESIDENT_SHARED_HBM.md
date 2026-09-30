# Resident tensors in the peer HBM window

The EDF memory kind controls device allocation as well as tensor layout.
`NpuDramShared` carries addresses consumed by another card's PE program.
`runtime/resident.rs` retains this kind for stacks, constants, fallback blocks,
and reusable public tensors. `TensorLayout.shared` participates in allocation
selection. Shared storage also serves private inputs with identical size and
copy fragments. A shared request following private storage receives a shared
allocation. This preserves local reuse between adjacent offloaded stages.
The runtime builds copy spans once and retains them through `Arc` references.
Resident allocation reuse requires identical device sizes and copy fragments.
Shared storage serves both shared and private requests with that exact layout.
Prefix shrinking uses the alignment-aware tail in [PE_COPY_TAIL.md](PE_COPY_TAIL.md).

## Address contract

For N cards and destination virtual ID V, the PE forms the remote base
`(0x80 + N + V * ((16 - N) / N)) << 32`.
The tensor's task offset supplies the low 32 bits of the resulting address.
Each outbound table entry selects a peer BAR4 mapping; that mapping includes
the PF reservation of 256 MiB. See [PE_PEER_HBM.md](PE_PEER_HBM.md).

| Region | Task offset | PE local address |
|---|---|---|
| Shared arena | `0x20000000 .. 0xffffffff` | `0xc020000000 .. 0xc0ffffffff` |
| Private arena | `0x100000000` upward | `0xc100000000` upward |

`RngdSession::reserve_shared_arena` reserves the low 3.5 GiB before allocation.
The selected HBM size bounds this reservation. `allocate_shared` advances its
own cursor, checks the window extent, and retains the common PF-local base.
Single-card sessions use their ordinary arena for both memory kinds.
The remaining HBM hosts private tensors, programs, and temporary zero buffers.

## GPT first-stage observation, 2026-09-29

`first_tokenwise_tw256.edf` has output blocks 14 and 15 of kind
`NpuDramShared`, with respective sizes 524288 and 368640 bytes per card.
Block 15 contains 64 rows of the 2880-column residual output on each card.
Stack ordinal 1 is also shared and contains 1474560 bytes for this stage.

An active first-stage argument table carried residual offset `0x4e906cb00`.
All four cards carried that same offset. Its upper bits changed the outbound
entry selected by native remote DMA. Card 0's destination for peer 1 became
`0x8be906cb00`, while its intended peer base was `0x8700000000`.
The local residual quarter remained exact; the other quarters held earlier
data. A capture after the first offloaded call showed these column spans:

| Output rows | Exact columns | Columns carrying earlier data |
|---|---|---|
| 0 through 63 | 0 through 719 | 720 through 2879 |
| 64 through 87 | 720 through 1439 | 0 through 719, 1440 through 2879 |

At the same boundary, all four shared stacks at task offset `0x33480000`
contained all 88 embedding rows exactly. The initial shared exchange and
Query projection therefore supplied a separate, working address path.

## Reading the native address construction

The first PE image is the chip 0, cluster 0 task from the EDF above.
The decoder and archive layout are in [FXB_FORMAT.md](FXB_FORMAT.md).
The image uses argv[2] for the private stack, argv[3] for the shared stack,
argv[18] for Query output, and argv[19] for residual output.

```sh
aarch64-linux-gnu-objdump -D -b binary -m aarch64 \
 --start-address=0x76d0 --stop-address=0x77e0 pe0.bin
```

At `0x76f8`, the PE loads argv[19]. At `0x7728`, it adds the selected remote
base to that offset. The next transfers at `0x7774` and `0x77d8` select the
remaining destination cards. These instructions make the allocation bound
part of the EDF execution contract.

The management footer supplies N at `0xfff80` and virtual ID at `0xfffe0`.
The PE uses `virtual_id & ~3` to select the four-card group.
Live task argv words follow the 24-byte Run header at SPM+`0x2a0000`.
Management access and dynamic SPM pointers are in [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md).

For a stopped host at the first stage return, the channel read
`os.pread(fd, 1474560, 0xc033480000)` captures the earlier shared stack.
The channel adds the PF reservation. Read each card's current argv before
choosing an output address; tensor buffers change across requests.
Use [RUNTIME_HBM_ADDRESS.md](RUNTIME_HBM_ADDRESS.md) for the complete conversion.

## Serving result
