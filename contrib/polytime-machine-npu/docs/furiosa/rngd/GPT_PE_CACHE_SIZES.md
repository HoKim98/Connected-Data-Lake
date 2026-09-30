# GPT PE code sizes and SPM cache

Primary EDF directory: `/mnt/build/polytime-goal2-gpt/target-contracts-legacy`.
Decode each EDF using the Python block in [FXB_FORMAT.md](FXB_FORMAT.md).
For every `nodes` entry with `Npu`, select `task_binaries_map`.
`binary_shape` gives [chips, clusters, instances, arena stride].
For each `binary_info` entry, read `actual_binary_size` from its instance.
The table gives the largest actual size across the eight PE groups.

| EDF stem | Actual bytes | Rounded to 4096 bytes |
|---|---:|---:|
|first_tokenwise_tw4|71904|73728|
|mid_tokenwise_moe_tw4|220144|221184|
|last_tokenwise_moe_with_lm_head_tw4|209840|212992|
|first_tokenwise_tw256|73968|77824|
|mid_tokenwise_moe_tw256|391040|393216|
|last_tokenwise_moe_with_lm_head_tw256|379776|380928|
|full_attention_b1_a128_kv0|50880|53248|

The three T4 tokenwise objects occupy 507904 rounded bytes per PE group.
The three T256 objects occupy 851968 rounded bytes. Attention objects add
separate allocations for the selected batch/key extents.

`runtime/pe_bootstrap.rs` assigns SPM 0x100000..0x1fffff to program caching.
The cursor at STATE+0xd0 advances in 4096-byte units; STATE+0xd8 enables it.
The table at `CACHED_TASKS` holds one u32 SPM address per task ID.
A cached address supplies the code entry on subsequent RUN operations.
A new object that exceeds the remaining space uses the streaming window.
The one-MiB cache therefore experiences capacity pressure when a request
uses both T256 prefill and T4 decoding. `Polytime PE timing` reports code-copy
and task ticks separately; divide each tick count by 25 for microseconds.

The allocator now continues at0x300000..0x37ffff after the first region fills.
This adds512KiB within the documented0x380000-byte SPM aperture. The runtime,
request tables and stack retain their addresses below0x300000. Both code
regions use page attribute0x407. The largest active prefill/decode objects
consume about1.4MiB per lead, within the combined1.5MiB allocation.
