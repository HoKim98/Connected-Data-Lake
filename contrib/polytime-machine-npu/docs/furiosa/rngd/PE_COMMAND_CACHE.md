# Resident PE command cache

The authored PE keeps a256KiB command region at SPM0x260000..0x29ffff.
Each PE group has its own region. Runtime state at0x2b00e0 holds its used end.
INIT resets that end to0x260000 and the host clears the group's command map.
Code, page tables, input frames, task tables and the stack use separate spans.

The host keys a stored frame by every byte of RUN/RUN_COPIES, including task,
arguments and ordered HBM copies. Frames occupy contiguous8-byte slots.
The first request keeps the full frame and writes `offset/8+1` to header u16
at byte6. The PE copies the received frame into that slot before execution.
The host uses the ordinary full request after this fixed region fills.

A later request uses opcode6, the original task ID and an8-byte body carrying
the slot number. The wire request is24 bytes regardless of the saved length.
The PE checks the used extent, stored slot tag, task ID and frame length.
It copies the saved frame back into INPUT0x2a0000, then follows its original
RUN/RUN_COPIES path. The task sees the usual argument storage and ordering.
The reply retains the original opcode and the existing task timing fields.

Locations: `runtime/wire.rs`, `runtime/driver.rs`, `runtime/pe_bootstrap.rs`
under `contrib/polytime-machine-npu/src/`.
The gateway generates the PE image through `pe_bootstrap::emit_image`.
Rebuild its host binary, close the active gateway, then start the same
deployment so its authored PE image and host wire implementation advance together.

The Qwen deployment uses `/mnt/build/polytime-goal3-qwen/gateway.json`.
It loads the ordinary `/mnt/build/polytime-goal3-qwen/serve/qwen-http.poly`.
The same-VM experiment uses the single script and request documented in
[QWEN_LLVM_GATEWAY.md](GOAL_STATUS_20260930.md).

During GPT weight loading, chip0 reported command end `0x2622a0` and
program cursor `0x180000`, with active task state0 and input opcode4
(HBM copy). Read these u64 fields at SPM+`0x2b00e0`, `0x2b00d0`,
and `0x2b0008`; the input opcode is the u16 at SPM+`0x2a0004`.
The management pointer recipe is in [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md).
