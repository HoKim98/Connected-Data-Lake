# GPT resident model memory admission

`guest/src/checkpoint.rs::host_resident_budget` reads the serving VM's
`/proc/meminfo` before selecting its ordinary resident model owner.
Procfs reports stat size0 and supplies current counters through a read.
`File::read_to_string` follows stat size, so this file requires an explicit
bounded read through `builtins::pipe::pread`.

The implementation opens the file, requests8192B at offset0, closes it,
decodes UTF-8, finds `MemAvailable:`, and converts KiB to bytes.
All operations use the ordinary guest filesystem API.
The memory decision applies to the same source on every placement target.

The checkpoint index declares65,248,815,744 payload bytes.
Resident admission requires payload plus one BF16 vocabulary table and 1 GiB:
67,480,824,448 B. The 64 vCPU / 104 GiB VM supplies its live available budget.
[GPT_STAGE_MEMORY_BUDGET.md](GPT_STAGE_MEMORY_BUDGET.md) gives the allocation arithmetic.

The preceding stat-sized read returned an empty string, selecting the
streamed owner. Its HTTP response was500 with decoder refusal, process
RSS631,412KiB, and resident PE call count0. The replacement directly
connects the live memory counter to `stage_model::Model::load`.

Read the boundary with:

```sh
stat -c %s /proc/meminfo
head -n 6 /proc/meminfo
sed -n '53,81p' examples/ai-inference/gpt-oss-120b/guest/src/checkpoint.rs
sed -n '519,550p' crates/wasm-direct-core/src/fs.rs
```

The model loader then reads encoded tensors once and retains the owner
through the process lifetime; request stages borrow these tensor arrays.
